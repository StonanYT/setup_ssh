#!/usr/bin/env bash
#
# setup_ssh.sh — быстрая и безопасная настройка входа по SSH
#
# Что делает:
#   1. Ставит openssh-server, если его нет
#   2. Спрашивает публичный ключ (текст / путь / генерация), валидирует его,
#      не даёт добавить дубликат
#   3. Настраивает sshd_config: вход только по ключу, без root, без пустых
#      паролей, урезанные шифры/MAC/KEX, таймауты неактивных сессий
#   4. По желанию меняет порт SSH
#   5. Открывает порт в файрволе (ufw / firewalld / nftables) с rate limiting
#   6. Ставит и настраивает fail2ban под sshd
#   7. Делает бэкапы всех файлов перед изменением
#   8. Перезапускает sshd
#
# Запускать от root (или через sudo).

set -euo pipefail

# ---------- Проверки ----------

if [[ $EUID -ne 0 ]]; then
    echo "Скрипт нужно запускать от root (sudo $0)" >&2
    exit 1
fi

TIMESTAMP=$(date +%Y%m%d_%H%M%S)
BACKUP_DIR="/root/ssh_setup_backups/$TIMESTAMP"
mkdir -p "$BACKUP_DIR"

backup_file() {
    local f="$1"
    if [[ -f "$f" ]]; then
        mkdir -p "$BACKUP_DIR$(dirname "$f")"
        cp -a "$f" "$BACKUP_DIR$f"
        echo "    [backup] $f -> $BACKUP_DIR$f"
    fi
}

# Определяем пакетный менеджер / systemd unit
if command -v apt >/dev/null 2>&1; then
    PKG_INSTALL="apt update -y && apt install -y"
    SSHD_SERVICE="ssh"
    FAIL2BAN_PKG="fail2ban"
elif command -v dnf >/dev/null 2>&1; then
    PKG_INSTALL="dnf install -y"
    SSHD_SERVICE="sshd"
    FAIL2BAN_PKG="fail2ban"
elif command -v yum >/dev/null 2>&1; then
    PKG_INSTALL="yum install -y"
    SSHD_SERVICE="sshd"
    FAIL2BAN_PKG="fail2ban"
else
    echo "Не удалось определить пакетный менеджер (apt/dnf/yum). Установи openssh-server вручную." >&2
    exit 1
fi

SSHD_CONFIG="/etc/ssh/sshd_config"
SSHD_CONFIG_D="/etc/ssh/sshd_config.d/99-hardening.conf"

echo "=== Настройка SSH ==="
echo "Бэкапы будут сохранены в: $BACKUP_DIR"
echo

# ---------- Установка ----------

if ! command -v sshd >/dev/null 2>&1; then
    echo "[*] openssh-server не найден, устанавливаю..."
    eval "$PKG_INSTALL openssh-server"
else
    echo "[*] openssh-server уже установлен."
fi

# ---------- Пользователь ----------

read -rp "Для какого пользователя настраиваем ключ? [${SUDO_USER:-root}]: " TARGET_USER
TARGET_USER=${TARGET_USER:-${SUDO_USER:-root}}

if ! id "$TARGET_USER" >/dev/null 2>&1; then
    echo "Пользователь $TARGET_USER не существует." >&2
    exit 1
fi

USER_HOME=$(eval echo "~$TARGET_USER")
SSH_DIR="$USER_HOME/.ssh"
AUTH_KEYS="$SSH_DIR/authorized_keys"

mkdir -p "$SSH_DIR"
touch "$AUTH_KEYS"
backup_file "$AUTH_KEYS"
chmod 700 "$SSH_DIR"
chmod 600 "$AUTH_KEYS"

# ---------- Ключ: получение ----------

echo
echo "Как добавить публичный ключ?"
echo "  1) Вставить текст ключа вручную"
echo "  2) Указать путь к .pub файлу"
echo "  3) Сгенерировать новую пару ключей на этом сервере (не рекомендуется, лучше генерить на клиенте)"
read -rp "Выбор [1/2/3]: " KEY_MODE

CANDIDATE_KEY_FILE=$(mktemp)
trap 'rm -f "$CANDIDATE_KEY_FILE"' EXIT

case "$KEY_MODE" in
    1)
        echo "Вставь публичный ключ (одна строка, начинается с ssh-ed25519 / ssh-rsa и т.п.):"
        read -r PUB_KEY
        echo "$PUB_KEY" > "$CANDIDATE_KEY_FILE"
        ;;
    2)
        read -rp "Путь к .pub файлу: " PUB_PATH
        if [[ ! -f "$PUB_PATH" ]]; then
            echo "Файл не найден: $PUB_PATH" >&2
            exit 1
        fi
        cp "$PUB_PATH" "$CANDIDATE_KEY_FILE"
        ;;
    3)
        KEY_PATH="/tmp/new_ssh_key_$$"
        ssh-keygen -t ed25519 -f "$KEY_PATH" -N "" -C "$TARGET_USER@$(hostname)"
        cp "${KEY_PATH}.pub" "$CANDIDATE_KEY_FILE"
        echo
        echo "=== ВАЖНО: сохрани приватный ключ себе прямо сейчас, потом он будет удалён с сервера ==="
        echo "--- Приватный ключ ($KEY_PATH) ---"
        cat "$KEY_PATH"
        echo "--- Конец приватного ключа ---"
        rm -f "$KEY_PATH" "${KEY_PATH}.pub"
        ;;
    *)
        echo "Неверный выбор." >&2
        exit 1
        ;;
esac

# ---------- Ключ: валидация ----------

if ! ssh-keygen -l -f "$CANDIDATE_KEY_FILE" >/dev/null 2>&1; then
    echo "Это не похоже на валидный публичный ключ SSH. Проверь формат (ssh-ed25519 AAAA... comment)." >&2
    exit 1
fi

KEY_FINGERPRINT=$(ssh-keygen -l -f "$CANDIDATE_KEY_FILE" | awk '{print $2}')
echo "[*] Ключ валиден. Fingerprint: $KEY_FINGERPRINT"

# ---------- Ключ: защита от дублей ----------

NEW_KEY_LINE=$(cat "$CANDIDATE_KEY_FILE")
DUPLICATE=0
while IFS= read -r existing_line; do
    [[ -z "$existing_line" ]] && continue
    [[ "$existing_line" == \#* ]] && continue
    echo "$existing_line" > /tmp/.existing_key_check.$$
    existing_fp=$(ssh-keygen -l -f /tmp/.existing_key_check.$$ 2>/dev/null | awk '{print $2}')
    rm -f /tmp/.existing_key_check.$$
    if [[ "$existing_fp" == "$KEY_FINGERPRINT" ]]; then
        DUPLICATE=1
        break
    fi
done < "$AUTH_KEYS"

if [[ "$DUPLICATE" -eq 1 ]]; then
    echo "[*] Такой ключ уже есть в $AUTH_KEYS, пропускаю добавление."
else
    echo "$NEW_KEY_LINE" >> "$AUTH_KEYS"
    echo "[*] Ключ добавлен в $AUTH_KEYS"
fi

chown -R "$TARGET_USER:$TARGET_USER" "$SSH_DIR"
chmod 600 "$AUTH_KEYS"

# ---------- Порт ----------

echo
read -rp "Сменить порт SSH? (по умолчанию 22) Введи новый порт или Enter чтобы оставить 22: " NEW_PORT
NEW_PORT=${NEW_PORT:-22}

# ---------- root-логин ----------

echo
read -rp "Разрешить логин под root по ключу? [y/N]: " ALLOW_ROOT
ALLOW_ROOT=${ALLOW_ROOT:-N}
if [[ "$ALLOW_ROOT" =~ ^[Yy]$ ]]; then
    ROOT_LOGIN_OPT="prohibit-password"
else
    ROOT_LOGIN_OPT="no"
fi

# ---------- Ограничение по пользователям ----------

read -rp "Ограничить SSH-доступ только пользователем $TARGET_USER (AllowUsers)? [Y/n]: " RESTRICT_USER
RESTRICT_USER=${RESTRICT_USER:-Y}

# ---------- fail2ban ----------

echo
read -rp "Установить и настроить fail2ban для SSH? [Y/n]: " ENABLE_F2B
ENABLE_F2B=${ENABLE_F2B:-Y}

# ---------- Пишем hardening-конфиг sshd ----------

echo
echo "[*] Пишу конфиг $SSHD_CONFIG_D"
backup_file "$SSHD_CONFIG_D"
mkdir -p /etc/ssh/sshd_config.d

{
    echo "# Сгенерировано setup_ssh.sh $(date)"
    echo "Port $NEW_PORT"
    echo "PermitRootLogin $ROOT_LOGIN_OPT"
    echo "PasswordAuthentication no"
    echo "KbdInteractiveAuthentication no"
    echo "PermitEmptyPasswords no"
    echo "PubkeyAuthentication yes"
    echo "ChallengeResponseAuthentication no"
    echo "X11Forwarding no"
    echo "MaxAuthTries 4"
    echo ""
    echo "# --- доп. hardening ---"
    echo "LogLevel VERBOSE"
    echo "ClientAliveInterval 300"
    echo "ClientAliveCountMax 2"
    echo "TCPKeepAlive yes"
    echo "LoginGraceTime 30"
    echo "MaxSessions 4"
    echo "MaxStartups 3:50:10"
    echo ""
    echo "# --- современные алгоритмы (OpenSSH 7.x+) ---"
    echo "KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512"
    echo "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr"
    echo "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com"
    if [[ "$RESTRICT_USER" =~ ^[Yy]$ ]]; then
        echo ""
        echo "AllowUsers $TARGET_USER"
    fi
} > "$SSHD_CONFIG_D"

# Убедимся что основной sshd_config подключает Include
if ! grep -q "^Include /etc/ssh/sshd_config.d/\*.conf" "$SSHD_CONFIG" 2>/dev/null; then
    backup_file "$SSHD_CONFIG"
    sed -i "1i Include /etc/ssh/sshd_config.d/*.conf" "$SSHD_CONFIG"
fi

# ---------- Проверка конфига перед перезапуском ----------

echo "[*] Проверяю синтаксис конфигурации..."
if ! sshd -t; then
    echo "Ошибка в конфигурации sshd! Смотри бэкап в $BACKUP_DIR, проверь $SSHD_CONFIG_D вручную." >&2
    exit 1
fi

# ---------- Firewall ----------

echo "[*] Настраиваю файрвол для порта $NEW_PORT..."
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
    if [[ "$NEW_PORT" == "22" ]]; then
        ufw limit OpenSSH
        echo "    ufw: rate-limited профиль OpenSSH (порт 22)"
    else
        ufw limit "$NEW_PORT"/tcp
        echo "    ufw: rate-limited порт $NEW_PORT/tcp"
    fi
elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
    firewall-cmd --permanent --add-port="$NEW_PORT"/tcp
    firewall-cmd --reload
    echo "    firewalld: разрешён порт $NEW_PORT/tcp (без встроенного rate limiting — это добавит fail2ban)"
elif command -v nft >/dev/null 2>&1; then
    echo "    Обнаружен nftables — открой порт $NEW_PORT/tcp вручную в своих правилах, если нужно."
else
    echo "    Активный файрвол не найден, пропускаю."
fi

# ---------- fail2ban ----------

if [[ "$ENABLE_F2B" =~ ^[Yy]$ ]]; then
    echo "[*] Устанавливаю fail2ban..."
    if ! command -v fail2ban-client >/dev/null 2>&1; then
        eval "$PKG_INSTALL $FAIL2BAN_PKG"
    fi

    F2B_JAIL="/etc/fail2ban/jail.d/sshd-custom.conf"
    backup_file "$F2B_JAIL"

    # Определяем, каким бэкендом читать логи (systemd почти везде сейчас)
    LOG_BACKEND="systemd"
    if [[ -f /var/log/auth.log ]]; then
        LOG_BACKEND="auto"
    fi

    cat > "$F2B_JAIL" << EOF
[sshd]
enabled  = true
port     = $NEW_PORT
backend  = $LOG_BACKEND
maxretry = 4
findtime = 10m
bantime  = 1h
bantime.increment = true
bantime.factor = 2
bantime.maxtime = 1w
EOF

    systemctl enable fail2ban
    systemctl restart fail2ban
    echo "    fail2ban: джейл sshd настроен (4 попытки / 10 мин -> бан от 1ч, растёт с повторами)"
fi

# ---------- Перезапуск sshd ----------

echo "[*] Перезапускаю $SSHD_SERVICE..."
systemctl enable "$SSHD_SERVICE"
systemctl restart "$SSHD_SERVICE"

echo
echo "=== Готово ==="
echo "Порт SSH: $NEW_PORT"
echo "Root-логин: $ROOT_LOGIN_OPT"
echo "Вход по паролю: отключён"
echo "fail2ban: $([[ "$ENABLE_F2B" =~ ^[Yy]$ ]] && echo включён || echo пропущен)"
echo "Бэкапы: $BACKUP_DIR"
echo
echo "!!! ПЕРЕД ТЕМ КАК ЗАКРЫТЬ ЭТУ СЕССИЮ !!!"
echo "Открой НОВЫЙ терминал и проверь, что вход по ключу работает:"
echo "    ssh -p $NEW_PORT $TARGET_USER@<адрес_сервера>"
echo "Если что-то не так — текущая сессия ещё активна, можно откатить конфиг:"
echo "    rm $SSHD_CONFIG_D && systemctl restart $SSHD_SERVICE"
echo "Все изменённые файлы забэкаплены в: $BACKUP_DIR (структура повторяет исходные пути)"
