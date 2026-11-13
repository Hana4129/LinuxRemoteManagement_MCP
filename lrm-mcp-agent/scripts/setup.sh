#!/bin/bash
set -euo pipefail

# Linux Agent setup script (run as root)
# Creates the dedicated user, installs the binary and config.
# With --provision it also configures the admin token hash, issues an MCP Server
# credential, registers it to the Console, then starts and verifies the agent.

USER="lrm-mcp-agent"
GROUP="lrm-mcp-agent"
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/lrm-mcp-agent"
DATA_DIR="/var/lib/lrm-mcp-agent"
LOG_DIR="/var/log/lrm-mcp-agent"
CONFIG_FILE="$CONFIG_DIR/config.yml"
SERVICE="lrm-mcp-agent"

# スクリプト自身の位置から配布ディレクトリを解決する (実行CWDに依存しない)
SOURCE_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

PROVISION=0
REGISTER_ONLY=0

# provision 実行結果 (Console登録が未完了だったとき、最終サマリーで
# 実際の登録コマンドを案内するため保持する)
REGISTRATION_INCOMPLETE=0
REGISTRATION_CONSOLE_URL=""
REGISTRATION_PENDING=""
TLS_CERT_FILE=""
TLS_KEY_FILE=""
TLS_CERT_DNS_NAME=""
TLS_CERT_SELF_SIGNED=0

# ファイルを カレント → スクリプトの親 → dist/<os>-<arch> の順に探す
find_source_file() {
    local candidate
    for candidate in "./$1" "$SOURCE_DIR/$1" "$SOURCE_DIR"/dist/*/"$1"; do
        if [ -f "$candidate" ]; then
            printf '%s' "$candidate"
            return 0
        fi
    done
    return 1
}

usage() {
    cat <<'USAGE'
Usage: setup.sh [--provision] [--register-only] [-h|--help]

No option:       Agentユーザー、ディレクトリ、バイナリ、config、systemd unitを導入
--provision:     SAN付きTLS証明書、管理token hash、credentialを設定し、
                 Console登録、サービス起動、health checkまで実行
--register-only: 保存済みcredential登録ペイロードをConsoleへ再送

証明書設定:
  LRM_AGENT_CERT_DNS_NAME      SAN接続名 (既定: hostname -f)
  LRM_AGENT_CERT_DNS_NAMES     追加SAN DNS名 (カンマ区切り)
  LRM_AGENT_CERT_IPS           追加SAN IP (カンマ区切り)
  LRM_AGENT_TLS_CERT_FILE      CA発行済み証明書 (chain PEM可)
  LRM_AGENT_TLS_KEY_FILE       対応する秘密鍵
  LRM_REISSUE_AGENT_CERT=1     既存証明書を明示的に置換
  LRM_AGENT_HEALTH_CA_FILE     health check用CA/証明書PEM

Provisionには LRM_SERVER_ID が必要です。その他のcredential、管理secret、
Console認証の設定は scripts/setup.sh --help を参照してください。

secretはコマンドライン引数へ渡さず、ログにも残さない。一時ファイルは終了時に削除する。
USAGE
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --provision) PROVISION=1 ;;
        --register-only) REGISTER_ONLY=1 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

# --register-only は「保存済みペイロードの提出」のみ行うため、導入処理はスキップする
if [ "$REGISTER_ONLY" -eq 0 ]; then

echo "=== Linux Agent Setup ==="

# Create group
if ! getent group "$GROUP" > /dev/null 2>&1; then
    groupadd --system "$GROUP"
    echo "Created group: $GROUP"
fi

# Create user
if ! id "$USER" > /dev/null 2>&1; then
    useradd --system --gid "$GROUP" --home-dir "$DATA_DIR" \
        --shell /usr/sbin/nologin --comment "Linux Agent" "$USER"
    echo "Created user: $USER"
fi

# Create directories
mkdir -p "$CONFIG_DIR" "$DATA_DIR/data" "$LOG_DIR"
chown "$USER:$GROUP" "$DATA_DIR" "$DATA_DIR/data" "$LOG_DIR"
chmod 700 "$DATA_DIR" "$DATA_DIR/data" "$LOG_DIR"

# Install binaries (if built)
for bin in lrm-mcp-agent credential-issue; do
    if src=$(find_source_file "$bin"); then
        cp "$src" "$INSTALL_DIR/$bin"
        chmod 755 "$INSTALL_DIR/$bin"
        echo "Installed binary to $INSTALL_DIR/$bin"
    else
        echo "WARN: $bin が見つからないため配置をスキップしました" >&2
        echo "      'make dist' (Dockerでlinux/amd64ビルド) または 'make build' を実行し、" >&2
        echo "      バイナリを $SOURCE_DIR へ置いてから再実行してください" >&2
    fi
done

# Install config (if not exists)
if [ ! -f "$CONFIG_FILE" ]; then
    if src=$(find_source_file "config.yml"); then
        cp "$src" "$CONFIG_FILE"
        echo "Installed config to $CONFIG_FILE"
    fi
fi

# Ensure config permissions are correct (always run)
if [ -f "$CONFIG_FILE" ]; then
    chmod 600 "$CONFIG_FILE"
    chown "$USER:$GROUP" "$CONFIG_FILE"
    echo "Config permissions set (user: $USER, perm: 600)"
fi

# Install systemd service
SERVICE_SRC="$SOURCE_DIR/scripts/lrm-mcp-agent.service"
if [ ! -f "$SERVICE_SRC" ] && [ -f "scripts/lrm-mcp-agent.service" ]; then
    SERVICE_SRC="scripts/lrm-mcp-agent.service"
fi
if [ -f "$SERVICE_SRC" ]; then
    cp "$SERVICE_SRC" /etc/systemd/system/lrm-mcp-agent.service
    systemctl daemon-reload
    systemctl enable lrm-mcp-agent
    echo "Installed systemd service"
fi

fi  # end of install block (--register-only は導入処理をスキップ)

# --------------------------------------------------------------- provision ---
# 以降は `setup.sh --provision` で実行される provision 処理。

provision_die() {
    echo "error: $*" >&2
    exit 1
}

# 対話可能かどうか (パイプ実行や LRM_NONINTERACTIVE=1 では false)
is_interactive() {
    if [ "${LRM_NONINTERACTIVE:-0}" = "1" ]; then
        return 1
    fi
    [ -t 0 ]
}

# credential-issue の実行ファイルを解決する
find_credential_issue() {
    if [ -n "${LRM_CREDENTIAL_ISSUE_BIN:-}" ]; then
        [ -x "$LRM_CREDENTIAL_ISSUE_BIN" ] || return 1
        printf '%s' "$LRM_CREDENTIAL_ISSUE_BIN"
        return 0
    fi
    local candidate
    for candidate in "$INSTALL_DIR/credential-issue" \
        "$SOURCE_DIR/credential-issue" \
        "./credential-issue" \
        "$SOURCE_DIR"/dist/*/credential-issue; do
        if [ -x "$candidate" ]; then
            printf '%s' "$candidate"
            return 0
        fi
    done
    command -v credential-issue 2>/dev/null
}

# config.yml の agent.listen から health check 用のポートを取り出す
agent_port() {
    local line listen="" sq="'"
    line=$(grep -E '^[[:space:]]*listen:' "$CONFIG_FILE" 2>/dev/null | head -1) || true
    if [ -n "$line" ]; then
        listen="${line#*listen:}"
        listen="${listen%%#*}"
        listen="${listen//[[:space:]]/}"
        listen="${listen//\"/}"
        listen="${listen//$sq/}"
    fi
    case "$listen" in
        "") printf '%s' "8443" ;;
        *:*) printf '%s' "${listen##*:}" ;;
        *) printf '%s' "$listen" ;;
    esac
}

# provision_tls_certificate は接続名をSANに含むAgentサーバー証明書を配置し、
# credential-issue経由でconfig.ymlへ安全に登録する。
provision_tls_certificate() {
    local issue_bin="$1" tmpdir="$2"
    local cert_dir="$DATA_DIR/data"
    local cert_file="$cert_dir/server.crt" key_file="$cert_dir/server.key"
    local supplied_cert="${LRM_AGENT_TLS_CERT_FILE:-}" supplied_key="${LRM_AGENT_TLS_KEY_FILE:-}"
    local cert_dns="${LRM_AGENT_CERT_DNS_NAME:-}"
    local dns_extra="${LRM_AGENT_CERT_DNS_NAMES:-}" ip_extra="${LRM_AGENT_CERT_IPS:-}"
    local san host

    [ -n "$cert_dns" ] || cert_dns=$(hostname -f 2>/dev/null || hostname)
    [[ "$cert_dns" =~ ^[A-Za-z0-9.-]+$ ]] || provision_die "不正な LRM_AGENT_CERT_DNS_NAME: $cert_dns"
    TLS_CERT_DNS_NAME="$cert_dns"
    TLS_CERT_FILE="$cert_file"
    TLS_KEY_FILE="$key_file"

    if { [ -n "$supplied_cert" ] && [ -z "$supplied_key" ]; } || { [ -z "$supplied_cert" ] && [ -n "$supplied_key" ]; }; then
        provision_die "LRM_AGENT_TLS_CERT_FILE と LRM_AGENT_TLS_KEY_FILE は両方指定してください"
    fi

    if [ -f "$cert_file" ] && [ -f "$key_file" ] && [ "${LRM_REISSUE_AGENT_CERT:-0}" != "1" ]; then
        if [ -n "$supplied_cert" ]; then
            provision_die "既存証明書を置き換えるには LRM_REISSUE_AGENT_CERT=1 を指定してください"
        fi
        echo "既存Agent TLS証明書を再利用します: $cert_file"
    else
        mkdir -p "$cert_dir"
        if [ -n "$supplied_cert" ]; then
            [ -r "$supplied_cert" ] || provision_die "TLS証明書が読めません: $supplied_cert"
            [ -r "$supplied_key" ] || provision_die "TLS秘密鍵が読めません: $supplied_key"
            if [ "$(readlink -f "$supplied_cert")" != "$(readlink -f "$cert_file")" ]; then
                cp -- "$supplied_cert" "$cert_file"
            fi
            if [ "$(readlink -f "$supplied_key")" != "$(readlink -f "$key_file")" ]; then
                cp -- "$supplied_key" "$key_file"
            fi
            TLS_CERT_SELF_SIGNED=0
        else
            command -v openssl >/dev/null 2>&1 || provision_die "証明書発行には openssl が必要です"
            san="DNS:$cert_dns,DNS:localhost,IP:127.0.0.1,IP:::1"
            dns_extra="${dns_extra//,/ }"
            # shellcheck disable=SC2086
            for host in $dns_extra; do
                [[ "$host" =~ ^[A-Za-z0-9.-]+$ ]] || provision_die "不正なDNS SAN名: $host"
                san="$san,DNS:$host"
            done
            ip_extra="${ip_extra//,/ }"
            # shellcheck disable=SC2086
            for host in $ip_extra; do
                [[ "$host" =~ ^[0-9A-Fa-f:.]+$ ]] || provision_die "不正なIP SAN値: $host"
                san="$san,IP:$host"
            done
            openssl req -x509 -nodes -days 397 -newkey rsa:3072 \
                -keyout "$key_file" -out "$cert_file" \
                -subj "/CN=$cert_dns" \
                -addext "subjectAltName=$san" \
                -addext "extendedKeyUsage=serverAuth" \
                -addext "keyUsage=digitalSignature,keyEncipherment" \
                >"$tmpdir/cert-issue.out" 2>&1 || {
                    cat "$tmpdir/cert-issue.out" >&2
                    provision_die "Agent TLS証明書の自己署名に失敗しました"
                }
            TLS_CERT_SELF_SIGNED=1
        fi
    fi

    chmod 644 "$cert_file"
    chmod 600 "$key_file"
    chown "$USER:$GROUP" "$cert_file" "$key_file"

    command -v openssl >/dev/null 2>&1 || provision_die "証明書検証には openssl が必要です"
    openssl x509 -in "$cert_file" -noout -checkhost "$cert_dns" >/dev/null 2>&1 ||
        provision_die "証明書SANに $cert_dns がありません (LRM_AGENT_CERT_DNS_NAME / 外部証明書を確認してください)"
    openssl x509 -in "$cert_file" -pubkey -noout >"$tmpdir/cert-public.pem" || provision_die "TLS証明書を読み取れません"
    openssl pkey -in "$key_file" -pubout >"$tmpdir/key-public.pem" 2>/dev/null || provision_die "TLS秘密鍵を読み取れません"
    cmp -s "$tmpdir/cert-public.pem" "$tmpdir/key-public.pem" || provision_die "TLS証明書と秘密鍵が一致しません"
    local cert_subject cert_issuer
    cert_subject=$(openssl x509 -in "$cert_file" -noout -subject -nameopt RFC2253 | sed 's/^subject=//')
    cert_issuer=$(openssl x509 -in "$cert_file" -noout -issuer -nameopt RFC2253 | sed 's/^issuer=//')
    if [ -n "$cert_subject" ] && [ "$cert_subject" = "$cert_issuer" ]; then
        TLS_CERT_SELF_SIGNED=1
    fi

    "$issue_bin" -set-server-cert -tls-cert-file "$cert_file" -tls-key-file "$key_file" \
        -config "$CONFIG_FILE" || provision_die "Agent TLS証明書パスのconfig設定に失敗しました"
    chown "$USER:$GROUP" "$CONFIG_FILE"
    chmod 600 "$CONFIG_FILE"

    local fingerprint
    fingerprint=$(openssl x509 -in "$cert_file" -noout -fingerprint -sha256 | sed 's/^[^=]*=//')
    echo "Agent TLS証明書: $cert_file"
    echo "Agent TLS鍵     : $key_file (秘密鍵。Agentホストから持ち出さない)"
    echo "証明書SAN       : $cert_dns"
    echo "SHA-256指紋     : $fingerprint"
}

run_provision() {
    umask 077

    local issue_bin
    if ! issue_bin=$(find_credential_issue); then
        echo "error: credential-issue CLI が見つかりません" >&2
        echo "  探した場所:" >&2
        echo "    \$LRM_CREDENTIAL_ISSUE_BIN / $INSTALL_DIR/credential-issue" >&2
        echo "    $SOURCE_DIR/credential-issue / $SOURCE_DIR/dist/*/credential-issue / PATH" >&2

        echo "  ビルド方法 (エージェントホストが linux/amd64 の場合):" >&2
        echo "    make dist    # Dockerで linux/amd64 をビルド (Goが無い環境でも可)" >&2
        echo "    make build   # Goがある環境でネイティブビルド" >&2
        echo "  ビルドしたバイナリを $SOURCE_DIR へ置くか、LRM_CREDENTIAL_ISSUE_BIN で指定して再実行:" >&2
        echo "    sudo ./scripts/setup.sh --provision" >&2
        exit 1
    fi
    [ -f "$CONFIG_FILE" ] || provision_die "config.yml が見つかりません: $CONFIG_FILE"

    local tmpdir
    tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/lrm-provision.XXXXXX")
    # 一時ファイル (secret / 登録ペイロード) は終了時に必ず削除する
    # shellcheck disable=SC2064
    trap "rm -rf -- '$tmpdir'" EXIT

    local server_id="${LRM_SERVER_ID:-}"
    local cred_name="${LRM_CREDENTIAL_NAME:-}"
    local cred_scope="${LRM_CREDENTIAL_SCOPE:-operator}"
    local console_url="${LRM_CONSOLE_URL:-}"

    if [ -z "$server_id" ] && is_interactive; then
        read -r -p "Console側のNode ID (server_id): " server_id || server_id=""
    fi
    [ -n "$server_id" ] || provision_die "LRM_SERVER_ID が未指定です (非対話実行では環境変数で指定してください)"
    [ -n "$cred_name" ] || cred_name="${server_id}-agent"
    case "$cred_scope" in
        readonly | operator) ;;
        *) provision_die "LRM_CREDENTIAL_SCOPE は readonly か operator です: $cred_scope" ;;
    esac
    if [ -z "$console_url" ] && is_interactive; then
        read -r -p "Console URL (例: https://console.example.jp / 空Enterで登録スキップ): " console_url || console_url=""
    fi
    console_url="${console_url%/}"

    echo ""
    echo "--- 1/5: Agent TLSサーバー証明書 ---"
    provision_tls_certificate "$issue_bin" "$tmpdir"

    echo ""
    echo "--- 2/5: Agent管理トークン (agent.admin_token_hash) ---"
    local admin_source="${LRM_AGENT_ADMIN_TOKEN_FILE:-}"
    if [ -z "$admin_source" ] && is_interactive; then
        local input_secret=""
        printf 'Agent管理secret (失効同期に使用 / 空Enterでスキップ): ' >&2
        read -r -s input_secret || input_secret=""
        echo >&2
        if [ -n "$input_secret" ]; then
            printf '%s' "$input_secret" >"$tmpdir/admin_secret"
            chmod 600 "$tmpdir/admin_secret"
            admin_source="$tmpdir/admin_secret"
        fi
        unset input_secret
    fi

    if [ -n "$admin_source" ]; then
        local replace_opt=""
        if [ "${LRM_REPLACE_ADMIN_TOKEN:-0}" = "1" ]; then
            replace_opt="-replace-admin-token"
        fi
        # shellcheck disable=SC2086
        if ! "$issue_bin" -set-admin-token -admin-token-file "$admin_source" \
            -config "$CONFIG_FILE" $replace_opt; then
            provision_die "admin_token_hash の設定に失敗しました (既存値と異なる場合は LRM_REPLACE_ADMIN_TOKEN=1 で置換できます)"
        fi
        chown "$USER:$GROUP" "$CONFIG_FILE" 2>/dev/null || true
        chmod 600 "$CONFIG_FILE"
        echo "      Console側 config の agent.admin_token に同じsecretを設定してください" >&2
    else
        echo "WARN: 管理secretが未指定のため admin_token_hash を設定していません" >&2
        echo "      Consoleからの失効同期を使う場合は後で設定してください:" >&2
        echo "        sudo credential-issue -set-admin-token -admin-token-file <secret> -config $CONFIG_FILE" >&2
    fi

    echo ""
    echo "--- 3/5: Agent credential 発行 (config.yml へ追記) ---"
    local reg_file="$tmpdir/registration.json"
    if ! "$issue_bin" -name "$cred_name" -scope "$cred_scope" -config "$CONFIG_FILE" -apply \
        -registration-file "$reg_file" -server-id "$server_id"; then
        provision_die "credential の発行に失敗しました (token id が重複している場合は LRM_CREDENTIAL_NAME を変えてください)"
    fi
    chown "$USER:$GROUP" "$CONFIG_FILE" 2>/dev/null || true
    chmod 600 "$CONFIG_FILE"

    echo ""
    echo "--- 4/5: Console 登録 (POST /api/agent-credentials) ---"
    local registered=0
    local pending_file="${LRM_PENDING_REGISTRATION_FILE:-$CONFIG_DIR/pending-registration.json}"
    if [ -n "$console_url" ]; then
        if console_register "$console_url" "$reg_file" "$tmpdir"; then
            registered=1
            rm -f "$reg_file"
        fi
    else
        echo "WARN: LRM_CONSOLE_URL が未指定のため Console登録をスキップしました" >&2
    fi

    if [ "$registered" -eq 0 ]; then
        # config.yml には credential を反映済みのため、生トークンを含む登録用ペイロードだけを
        # 0600 で保存して再送できるようにする (Agent設定はロールバックしない)。
        install -m 600 "$reg_file" "$pending_file" 2>/dev/null || cp "$reg_file" "$pending_file"
        chmod 600 "$pending_file"
        REGISTRATION_INCOMPLETE=1
        REGISTRATION_CONSOLE_URL="$console_url"
        REGISTRATION_PENDING="$pending_file"
        echo "      未登録のため登録用ペイロードを保存しました (生トークンを含む / 0600):" >&2
        echo "        $pending_file" >&2
        if [ "${LRM_REQUIRE_REGISTRATION:-0}" = "1" ]; then
            print_register_guidance >&2
            provision_die "Console登録が完了していません (LRM_REQUIRE_REGISTRATION=1)"
        fi
        echo "      登録コマンドは最終サマリー (--register-only) を参照してください" >&2
    fi

    echo ""
    echo "--- 5/5: サービス起動と疎通確認 ---"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload 2>/dev/null || true
        if systemctl restart "$SERVICE"; then
            sleep 1
            systemctl is-active "$SERVICE" || true
        else
            echo "WARN: systemctl restart $SERVICE に失敗しました (journalctl -u $SERVICE を確認してください)" >&2
        fi
    else
        echo "WARN: systemctl が無いためサービス操作をスキップしました (コンテナ等)" >&2
    fi

    local port health_url health_code="" health_ca_file=""
    port=$(agent_port)
    health_url="https://$TLS_CERT_DNS_NAME:$port/v1/health"
    health_ca_file="${LRM_AGENT_HEALTH_CA_FILE:-}"
    if [ -z "$health_ca_file" ] && [ "$TLS_CERT_SELF_SIGNED" = "1" ]; then
        health_ca_file="$TLS_CERT_FILE"
    fi
    if command -v curl >/dev/null 2>&1; then
        local curl_tls_args=()
        if [ "${LRM_AGENT_HEALTH_INSECURE:-0}" = "1" ]; then
            curl_tls_args=(-k)
        elif [ -n "$health_ca_file" ]; then
            curl_tls_args=(--cacert "$health_ca_file")
        fi
        health_code=$(curl -sS "${curl_tls_args[@]}" \
            --resolve "$TLS_CERT_DNS_NAME:$port:127.0.0.1" \
            -o "$tmpdir/health.json" -w '%{http_code}' "$health_url" 2>/dev/null) || health_code=""
        if [ "$health_code" = "200" ]; then
            echo "      health check OK ($health_url)" >&2
        else
            echo "WARN: health check が HTTP ${health_code:-接続失敗} を返しました: $health_url" >&2
        fi
    fi

    echo ""
    echo "=== Provision summary ==="
    echo "  server_id       : $server_id"
    echo "  credential name : $cred_name"
    echo "  scope           : $cred_scope"
    if [ "$registered" -eq 1 ]; then
        echo "  Console登録     : OK"
    else
        echo "  Console登録     : 未完了 (登録用ペイロード: $pending_file)"
    fi
    echo "  config.yml      : $CONFIG_FILE"
    echo "  health check    : $health_url"
    if [ "$TLS_CERT_SELF_SIGNED" = "1" ]; then
        echo "  TLS trust       : $TLS_CERT_FILE をMCP Serverへ安全にコピーし、"
        echo "                    agent.tls_verify にそのファイルまたは連結CA bundleのパスを設定してください"
    else
        echo "  TLS trust       : CA発行証明書。MCP Server側で発行CAが信頼されていることを確認してください"
    fi
}

# curl 設定ファイル (-K) に埋め込む値のエスケープ (バックスラッシュとダブルクォート)
escape_curl_value() {
    local value="$1" bs='\' dq='"'
    value="${value//$bs/$bs$bs}"
    value="${value//$dq/$bs$dq}"
    printf '%s' "$value"
}

# console_register は登録用ペイロードを Console の
# POST /api/agent-credentials へ提出する。
#
#   $1 console_url (例: https://console.example.jp)
#   $2 payload     登録用 JSON ファイル
#   $3 workdir     curl の一時作業ディレクトリ (既存のディレクトリ)
#
# 認証情報とペイロードは curl の設定ファイル (-K) 経由で渡すため、argv・履歴・
# プロセス一覧へ露出しない。成功 (200/201) 時のみ true を返す。
console_register() {
    local console_url="${1%/}" payload="$2" workdir="$3"
    local curl_conf="$workdir/curl.conf" header_line="" password=""
    {
        printf 'url = "%s/api/agent-credentials"\n' "$console_url"
        printf 'request = "POST"\n'
        printf 'header = "Content-Type: application/json"\n'
        printf 'data-binary = "@%s"\n' "$payload"
        printf 'output = "%s/response.json"\n' "$workdir"
        printf 'silent\nshow-error\n'
        if [ "${LRM_CONSOLE_CURL_INSECURE:-0}" = "1" ]; then
            printf 'insecure\n'
        fi
        if [ -n "${LRM_CONSOLE_AUTH_HEADER_FILE:-}" ]; then
            [ -r "$LRM_CONSOLE_AUTH_HEADER_FILE" ] ||
                provision_die "LRM_CONSOLE_AUTH_HEADER_FILE が読めません: $LRM_CONSOLE_AUTH_HEADER_FILE"
            # 1行1ヘッダ (複数行可): 例 "Authorization: Basic ..." /
            # "Cookie: lrm_session=..." + "X-CSRF-Token: ..." (OIDCセッション併用時)
            while IFS= read -r header_line || [ -n "$header_line" ]; do
                header_line=$(printf '%s' "$header_line" | tr -d '\r')
                [ -n "$header_line" ] || continue
                printf 'header = "%s"\n' "$(escape_curl_value "$header_line")"
            done <"$LRM_CONSOLE_AUTH_HEADER_FILE"
        elif [ -n "${LRM_CONSOLE_USER:-}" ] && [ -n "${LRM_CONSOLE_PASSWORD_FILE:-}" ]; then
            [ -r "$LRM_CONSOLE_PASSWORD_FILE" ] ||
                provision_die "LRM_CONSOLE_PASSWORD_FILE が読めません: $LRM_CONSOLE_PASSWORD_FILE"
            password=$(tr -d '\r\n' <"$LRM_CONSOLE_PASSWORD_FILE")
            printf 'user = "%s:%s"\n' "$LRM_CONSOLE_USER" "$(escape_curl_value "$password")"
            unset password
        else
            echo "WARN: Console認証情報が未指定です。Console側で認証が無効な場合のみ続行できます" >&2
            echo "      (LRM_CONSOLE_AUTH_HEADER_FILE か LRM_CONSOLE_USER + LRM_CONSOLE_PASSWORD_FILE を指定)" >&2
        fi
    } >"$curl_conf"

    local http_code=""
    http_code=$(curl -K "$curl_conf" -w '%{http_code}' 2>"$workdir/curl.err") || true
    if [ "$http_code" = "200" ] || [ "$http_code" = "201" ]; then
        echo "      Console登録OK (HTTP $http_code)" >&2
        head -c 500 "$workdir/response.json" 2>/dev/null >&2 || true
        echo "" >&2
        return 0
    fi
    echo "ERROR: Console登録に失敗しました (HTTP ${http_code:-接続失敗})" >&2
    head -c 500 "$workdir/response.json" 2>/dev/null >&2 || true
    head -c 500 "$workdir/curl.err" 2>/dev/null >&2 || true
    echo "" >&2
    return 1
}

# print_register_guidance は Console 登録の再送コマンドを案内する。
# 秘密値 (password 等) は一切表示せず、利用者が既に持つ LRM_* 変数/ファイルパスを参照する。
print_register_guidance() {
    local url="${REGISTRATION_CONSOLE_URL:-}"
    local pending="${REGISTRATION_PENDING:-$CONFIG_DIR/pending-registration.json}"
    [ -n "$url" ] || url="<CONSOLE_URL>"

    cat <<EOF

── Console 登録が未完了です ────────────────────────────────────
保存された登録用ペイロードを Console へ1回だけ提出してください。
提出が成功すると、ペイロード (生トークンを含む) は自動的に削除されます。

  # 1) Basic 認証の場合 (最も一般的):
  sudo LRM_CONSOLE_URL=$url \\
       LRM_CONSOLE_USER=<Consoleのユーザー名> \\
       LRM_CONSOLE_PASSWORD_FILE=<パスワードを格納したファイル> \\
       $0 --register-only

  # 2) 認証ヘッダ (OIDC / ブラウザセッション) の場合:
  sudo LRM_CONSOLE_URL=$url \\
       LRM_CONSOLE_AUTH_HEADER_FILE=<1行1ヘッダのファイル> \\
       $0 --register-only
       # 例: "Cookie: lrm_session=..." と "X-CSRF-Token: ..." の2行

  # 3) Console 側の認証が無効な場合:
  sudo LRM_CONSOLE_URL=$url $0 --register-only

  # (手動 curl で提出する場合の例):
  #   curl -sS -X POST '$url/api/agent-credentials' \\
  #     -u '<user>:<password>' -H 'Content-Type: application/json' \\
  #     --data-binary @$pending && rm -f $pending

  ※ TLS検証をスキップする場合は LRM_CONSOLE_CURL_INSECURE=1 を付与してください。
  ※ 同じ credential 名での 'setup.sh --provision' 再実行は token id 重複で失敗します。
    必ず上記 '--register-only' または手動 curl で提出してください。
────────────────────────────────────────────────────────────────
EOF
}

# run_register_only は保存済みの登録用ペイロードを Console へ1回だけ提出する。
# credential の発行や config.yml の更新は行わない (Agent設定は変更しない)。
run_register_only() {
    umask 077
    local pending_file="${LRM_PENDING_REGISTRATION_FILE:-$CONFIG_DIR/pending-registration.json}"
    local console_url="${LRM_CONSOLE_URL:-}"

    echo "=== Console 登録の再送 (--register-only) ==="
    if [ ! -f "$pending_file" ]; then
        echo "ERROR: 登録用ペイロードが見つかりません: $pending_file" >&2
        echo "  (すでに登録済みか削除済みの可能性があります。" >&2
        echo "   Consoleのノード一覧で対象ノードが「導入済み・稼働中」か確認してください)" >&2
        exit 1
    fi

    if [ -z "$console_url" ] && is_interactive; then
        read -r -p "Console URL (例: https://console.example.jp): " console_url || console_url=""
    fi
    [ -n "$console_url" ] ||
        provision_die "LRM_CONSOLE_URL が未指定です (例: sudo LRM_CONSOLE_URL=https://console.example.jp $0 --register-only)"

    local tmpdir
    tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/lrm-register.XXXXXX")
    # shellcheck disable=SC2064
    trap "rm -rf -- '$tmpdir'" EXIT

    if console_register "$console_url" "$pending_file" "$tmpdir"; then
        # 登録済みの再送は二重登録になるため、成功時のみペイロードを削除する
        rm -f "$pending_file"
        echo ""
        echo "  Console登録が完了しました。登録用ペイロードを削除しました: $pending_file"
        echo "  Consoleのノード一覧が「導入済み・稼働中」になったことを確認してください。"
    else
        echo "  登録用ペイロードを保持しました (再送できます): $pending_file" >&2
        echo "  URL・認証情報、および Console 側にこのサーバーIDが登録済みでないかを確認してください。" >&2
        exit 1
    fi
}

if [ "$REGISTER_ONLY" -eq 1 ]; then
    run_register_only
    exit 0
fi

if [ "$PROVISION" -eq 1 ]; then
    run_provision
fi

echo ""
echo "=== Setup complete ==="
echo ""
if [ "$PROVISION" -eq 1 ]; then
    if [ "$REGISTRATION_INCOMPLETE" -eq 1 ]; then
        print_register_guidance
    else
        echo "Provisionの結果は上記の summary を参照してください (Console登録も完了しています)。"
    fi
else
    echo "Next steps:"
    echo "  1. (推奨) 失効同期用のAdmin secretを設定する:"
    echo "       printf '%s' '<admin-secret>' > /root/.lrm-admin-secret && chmod 600 /root/.lrm-admin-secret"
    echo "       sudo credential-issue -set-admin-token -admin-token-file /root/.lrm-admin-secret \\"
    echo "         -config $CONFIG_FILE"
    echo "       # 同じsecretを Console 側 config の agent.admin_token にも設定する"
    echo "  2. MCP Server用credentialを発行する (Agent側・標準フロー):"
    echo "       sudo credential-issue -name <credential-name> -scope operator -config $CONFIG_FILE \\"
    echo "         -apply -registration-file /root/registration.json -server-id <server-id>"
    echo "       # /root/registration.json (0600) をConsoleのPOST /api/agent-credentialsへ一度だけ提出し削除"
    echo "  3. 上記1〜2をまとめて行う場合: sudo ./scripts/setup.sh --provision"
    echo "  4. Start: systemctl start lrm-mcp-agent"
    echo "  5. Check status: systemctl status lrm-mcp-agent"
    echo ""
    echo "  (旧方式: sudo ./scripts/setup-tokens.sh — 対話入力によるhash設定。credential-issue を推奨)"
fi
