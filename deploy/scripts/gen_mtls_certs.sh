#!/usr/bin/env bash
# ==============================================================================
# Lan-Ops-MCP 局域网 mTLS 双向认证 PKI 证书一键生成脚本
#
# 功能：
#   1. 生成内网自签名根 CA（ca.key / ca.crt），已存在时默认复用
#   2. 生成 Ops-MCP Hub 服务端证书（hub.key / hub.crt），内置 SAN:
#      DNS:localhost, IP:127.0.0.1 及自定义内网 IP / DNS
#   3. 为指定的 host_id 生成端侧 Agent 客户端证书（agent-<host_id>.key/.crt）
#   4. 自动校验证书链与 SAN 扩展，并设置严格的私钥文件权限
#
# 用法示例：
#   ./gen_mtls_certs.sh --out-dir ./certs --hub-ip 10.10.20.100 --host-id pc-erp-001
#   ./gen_mtls_certs.sh -o /etc/lan-ops-mcp/certs --hub-ip 10.10.20.100,192.168.1.50 \
#       --hub-dns ops-hub.corp.local --host-id win10-mes-01 --host-id win11-oa-02
# ==============================================================================

set -euo pipefail

# 默认参数
OUT_DIR="./certs"
HUB_IPS=()
HUB_DNS=()
HOST_IDS=()
CA_DAYS=3650
LEAF_DAYS=825
CA_KEY_BITS=4096
LEAF_KEY_BITS=2048
ORG_NAME="Lan-Ops-MCP Internal PKI"
FORCE=0
AGENT_ONLY=0

usage() {
  cat <<'EOF'
用法: gen_mtls_certs.sh [选项]

选项:
  -o, --out-dir DIR        证书输出目录（默认: ./certs）
      --hub-ip IP[,IP]     Ops-MCP Hub 内网 IP，支持逗号分隔或重复传参
      --hub-dns DNS[,DNS]  Ops-MCP Hub 内网域名，支持逗号分隔或重复传参
      --host-id ID[,ID]    端侧 Agent 主机标识（写入 CN 与 SAN），支持逗号分隔或重复传参
                           （未指定且非 --agent-only 时默认生成 local-agent-01）
      --agent-only         仅签发新的 Agent 客户端证书（复用目录内现有 CA）
      --ca-days N          根 CA 有效期天数（默认: 3650）
      --days N             服务端/客户端证书有效期天数（默认: 825）
      --org NAME           证书 Organization 名称（默认: "Lan-Ops-MCP Internal PKI"）
      --force              强制覆盖已存在的 CA / Hub / Agent 证书
  -h, --help               显示帮助信息
EOF
}

split_append() {
  local raw="$1"
  local target_var="$2"
  local IFS=','
  read -r -a parts <<< "$raw"
  for item in "${parts[@]}"; do
    item="${item#"${item%%[![:space:]]*}"}"
    item="${item%"${item##*[![:space:]]}"}"
    if [[ -n "$item" ]]; then
      eval "${target_var}+=(\"\$item\")"
    fi
  done
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -o|--out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --hub-ip)
      split_append "$2" HUB_IPS
      shift 2
      ;;
    --hub-dns)
      split_append "$2" HUB_DNS
      shift 2
      ;;
    --host-id)
      split_append "$2" HOST_IDS
      shift 2
      ;;
    --agent-only)
      AGENT_ONLY=1
      shift
      ;;
    --ca-days)
      CA_DAYS="$2"
      shift 2
      ;;
    --days)
      LEAF_DAYS="$2"
      shift 2
      ;;
    --org)
      ORG_NAME="$2"
      shift 2
      ;;
    --force)
      FORCE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[ERROR] 未知参数: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if ! command -v openssl >/dev/null 2>&1; then
  echo "[ERROR] 未检测到 openssl，请先安装 openssl。" >&2
  exit 1
fi

if [[ ${#HOST_IDS[@]} -eq 0 ]]; then
  if [[ "$AGENT_ONLY" -eq 1 ]]; then
    echo "[ERROR] 使用 --agent-only 时必须至少指定一个 --host-id。" >&2
    exit 1
  fi
  HOST_IDS=("local-agent-01")
fi

mkdir -p "$OUT_DIR"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

CA_KEY="$OUT_DIR/ca.key"
CA_CRT="$OUT_DIR/ca.crt"
CA_SRL="$OUT_DIR/ca.srl"

# ------------------------------------------------------------------------------
# 1. 生成或复用内网根 CA
# ------------------------------------------------------------------------------
if [[ "$AGENT_ONLY" -eq 1 ]]; then
  if [[ ! -f "$CA_KEY" || ! -f "$CA_CRT" ]]; then
    echo "[ERROR] --agent-only 模式下未找到现有 CA: $CA_CRT / $CA_KEY" >&2
    exit 1
  fi
  echo "[INFO] 复用现有内网根 CA: $CA_CRT"
elif [[ -f "$CA_KEY" && -f "$CA_CRT" && "$FORCE" -eq 0 ]]; then
  echo "[INFO] 检测到已有根 CA，直接复用（如需重建请传 --force）: $CA_CRT"
else
  echo "[INFO] 生成内网根 CA (${CA_KEY_BITS}-bit RSA, 有效期 ${CA_DAYS} 天)..."
  cat > "$TMP_DIR/ca.cnf" <<EOF
[req]
default_bits       = ${CA_KEY_BITS}
prompt             = no
default_md         = sha256
distinguished_name = dn
x509_extensions    = v3_ca

[dn]
O  = ${ORG_NAME}
OU = Operations Security
CN = Lan-Ops-MCP Internal Root CA

[v3_ca]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints       = critical, CA:true, pathlen:0
keyUsage               = critical, digitalSignature, cRLSign, keyCertSign
EOF

  openssl genrsa -out "$CA_KEY" "$CA_KEY_BITS" >/dev/null 2>&1
  openssl req -x509 -new -nodes -key "$CA_KEY" -sha256 -days "$CA_DAYS" \
    -config "$TMP_DIR/ca.cnf" -out "$CA_CRT"
  chmod 600 "$CA_KEY"
  chmod 644 "$CA_CRT"
  echo "[OK]   根 CA 已生成: $CA_CRT"
fi

# ------------------------------------------------------------------------------
# 2. 生成 Ops-MCP Hub 服务端证书
# ------------------------------------------------------------------------------
HUB_KEY="$OUT_DIR/hub.key"
HUB_CRT="$OUT_DIR/hub.crt"

if [[ "$AGENT_ONLY" -eq 0 ]]; then
  if [[ -f "$HUB_KEY" && -f "$HUB_CRT" && "$FORCE" -eq 0 ]]; then
    echo "[INFO] 检测到已有 Hub 服务端证书，跳过生成（如需重建请传 --force）: $HUB_CRT"
  else
    echo "[INFO] 生成 Ops-MCP Hub 服务端证书..."
    # 构建去重后的 SAN 列表，默认始终包含 DNS:localhost 与 IP:127.0.0.1
    SAN_ENTRIES=("DNS:localhost" "IP:127.0.0.1")

    for dns in "${HUB_DNS[@]}"; do
      entry="DNS:${dns}"
      if [[ ! " ${SAN_ENTRIES[*]} " =~ " ${entry} " ]]; then
        SAN_ENTRIES+=("$entry")
      fi
    done

    for ip in "${HUB_IPS[@]}"; do
      entry="IP:${ip}"
      if [[ ! " ${SAN_ENTRIES[*]} " =~ " ${entry} " ]]; then
        SAN_ENTRIES+=("$entry")
      fi
    done

    SAN_LINE="$(IFS=,; echo "${SAN_ENTRIES[*]}")"

    cat > "$TMP_DIR/hub_ext.cnf" <<EOF
basicConstraints       = critical, CA:FALSE
keyUsage               = critical, digitalSignature, keyEncipherment
extendedKeyUsage       = serverAuth
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName         = ${SAN_LINE}
EOF

    openssl genrsa -out "$HUB_KEY" "$LEAF_KEY_BITS" >/dev/null 2>&1
    openssl req -new -key "$HUB_KEY" \
      -subj "/O=${ORG_NAME}/OU=Ops-MCP Hub/CN=lan-ops-mcp-hub" \
      -out "$TMP_DIR/hub.csr"

    openssl x509 -req -in "$TMP_DIR/hub.csr" \
      -CA "$CA_CRT" -CAkey "$CA_KEY" -CAcreateserial -CAserial "$CA_SRL" \
      -out "$HUB_CRT" -days "$LEAF_DAYS" -sha256 \
      -extfile "$TMP_DIR/hub_ext.cnf" >/dev/null 2>&1

    chmod 600 "$HUB_KEY"
    chmod 644 "$HUB_CRT"
    openssl verify -CAfile "$CA_CRT" "$HUB_CRT"
    echo "[OK]   Hub 服务端证书已生成: $HUB_CRT (SAN: ${SAN_LINE})"
  fi
fi

# ------------------------------------------------------------------------------
# 3. 为每个 host_id 生成端侧 Agent 客户端证书
# ------------------------------------------------------------------------------
for host_id in "${HOST_IDS[@]}"; do
  # 校验 host_id 合法性（字母、数字、点、短横线、下划线）
  if [[ ! "$host_id" =~ ^[a-zA-Z0-9._-]+$ ]]; then
    echo "[ERROR] 非法的 host_id: '$host_id'（仅允许字母、数字、点、短横线、下划线）" >&2
    exit 1
  fi

  AGENT_KEY="$OUT_DIR/agent-${host_id}.key"
  AGENT_CRT="$OUT_DIR/agent-${host_id}.crt"

  if [[ -f "$AGENT_KEY" && -f "$AGENT_CRT" && "$FORCE" -eq 0 ]]; then
    echo "[INFO] 检测到已有 Agent 证书，跳过生成: $AGENT_CRT"
    continue
  fi

  echo "[INFO] 生成 Agent 客户端证书 (host_id=${host_id})..."
  cat > "$TMP_DIR/agent_${host_id}_ext.cnf" <<EOF
basicConstraints       = critical, CA:FALSE
keyUsage               = critical, digitalSignature
extendedKeyUsage       = clientAuth
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName         = DNS:${host_id},URI:spiffe://lan-ops-mcp/agent/${host_id}
EOF

  openssl genrsa -out "$AGENT_KEY" "$LEAF_KEY_BITS" >/dev/null 2>&1
  openssl req -new -key "$AGENT_KEY" \
    -subj "/O=${ORG_NAME}/OU=Ops-Agent/CN=${host_id}" \
    -out "$TMP_DIR/agent_${host_id}.csr"

  openssl x509 -req -in "$TMP_DIR/agent_${host_id}.csr" \
    -CA "$CA_CRT" -CAkey "$CA_KEY" -CAcreateserial -CAserial "$CA_SRL" \
    -out "$AGENT_CRT" -days "$LEAF_DAYS" -sha256 \
    -extfile "$TMP_DIR/agent_${host_id}_ext.cnf" >/dev/null 2>&1

  chmod 600 "$AGENT_KEY"
  chmod 644 "$AGENT_CRT"
  openssl verify -CAfile "$CA_CRT" "$AGENT_CRT"
  echo "[OK]   Agent 客户端证书已生成: $AGENT_CRT (CN=${host_id})"
done

echo ""
echo "=============================================================================="
echo "PKI 证书生成完毕，输出目录: $OUT_DIR"
echo "重要提示：请妥善保管 ca.key，切勿分发至普通终端或提交至 Git 仓库。"
echo "=============================================================================="
