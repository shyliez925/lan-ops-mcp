#!/usr/bin/env bash
# ==============================================================================
# Lan-Ops-MCP 局域网 mTLS 双向认证 + Hub Ed25519 能力签名密钥分层生成脚本
#
# 信任域分层输出目录（严格最小权限隔离）：
#   <out>/ca/                  仅保留在离线/受控签发机：ca.crt, ca.key, ca.srl
#   <out>/hub/                 仅放置 Hub 必需的 6 个文件：
#                              ca.crt, hub.crt, hub.key (0600),
#                              hub_ed25519.key (0600), hub_ed25519.pub, hub_ed25519.pub.b64
#   <out>/agents/<host_id>/    每台终端独立子目录：
#                              ca.crt, agent.crt, agent.key (0600),
#                              hub_ed25519.pub, hub_ed25519.pub.b64
#
# 安全基线：
#   - 启动即设置 umask 077，并对输出根目录及各级子目录执行 chmod 700，
#     彻底消除私钥生成瞬间出现 0644 的权限竞争窗口。
#   - hub_ed25519.key（能力令牌签名私钥）仅存放于 <out>/hub/，严禁下发至终端。
#   - 严禁将 <out>/ca/ 或 <out>/agents/ 复制到 Hub 容器宿主机。
#   - 中期建议通过 SCEP / EST (RFC 7030) 或 AD CS Auto-Enrollment 实现端侧本地生成私钥，
#     避免 Agent 私钥经由 SMB 共享传输。
#
# 用法示例：
#   ./gen_mtls_certs.sh --out-dir ./certs --hub-ip 10.10.20.100 --host-id pc-erp-001
#   ./gen_mtls_certs.sh -o /etc/lan-ops-mcp/certs --hub-ip 10.10.20.100,192.168.1.50 \
#       --hub-dns ops-hub.corp.local --host-id win10-mes-01 --host-id win11-oa-02
#   ./gen_mtls_certs.sh --out-dir ./certs --agent-only --host-id pc-oa-003
# ==============================================================================

set -euo pipefail
umask 077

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
  -o, --out-dir DIR        证书输出根目录（默认: ./certs）
      --hub-ip IP[,IP]     Ops-MCP Hub 内网 IP，支持逗号分隔或重复传参
      --hub-dns DNS[,DNS]  Ops-MCP Hub 内网域名，支持逗号分隔或重复传参
      --host-id ID[,ID]    端侧 Agent 主机标识（写入 CN 与 SAN），支持逗号分隔或重复传参
                           （未指定且非 --agent-only 时默认生成 local-agent-01）
      --agent-only         仅签发新的 Agent 客户端证书（复用 <out>/ca/ 与 <out>/hub/ 中的 Ed25519 公钥）
      --ca-days N          根 CA 有效期天数（默认: 3650）
      --days N             服务端/客户端证书有效期天数（默认: 825）
      --org NAME           证书 Organization 名称（默认: "Lan-Ops-MCP Internal PKI"）
      --force              强制覆盖已存在的 CA / Hub / Ed25519 / Agent 密钥与证书
  -h, --help               显示帮助信息

输出目录结构:
  <out>/ca/                ca.crt, ca.key, ca.srl   (仅签发机留存，严禁外传)
  <out>/hub/               ca.crt, hub.crt, hub.key, hub_ed25519.key, hub_ed25519.pub, hub_ed25519.pub.b64
  <out>/agents/<host_id>/  ca.crt, agent.crt, agent.key, hub_ed25519.pub, hub_ed25519.pub.b64
EOF
}

split_append() {
  local raw="$1"
  local target_var="$2"
  local IFS=','
  local parts=()
  read -r -a parts <<< "$raw"
  for item in "${parts[@]}"; do
    item="${item#"${item%%[![:space:]]*}"}"
    item="${item%"${item##*[![:space:]]}"}"
    if [[ -n "$item" ]]; then
      case "$target_var" in
        HUB_IPS)  HUB_IPS+=("$item") ;;
        HUB_DNS)  HUB_DNS+=("$item") ;;
        HOST_IDS) HOST_IDS+=("$item") ;;
        *)
          echo "[ERROR] 内部错误: 未知数组名 $target_var" >&2
          exit 1
          ;;
      esac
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

# 信任域分层目录
CA_DIR="$OUT_DIR/ca"
HUB_DIR="$OUT_DIR/hub"
AGENTS_DIR="$OUT_DIR/agents"

mkdir -p "$OUT_DIR" "$CA_DIR" "$AGENTS_DIR"
chmod 700 "$OUT_DIR" "$CA_DIR" "$AGENTS_DIR"
if [[ "$AGENT_ONLY" -eq 0 ]]; then
  mkdir -p "$HUB_DIR"
  chmod 700 "$HUB_DIR"
fi

TMP_DIR="$(mktemp -d)"
chmod 700 "$TMP_DIR"
trap 'rm -rf "$TMP_DIR"' EXIT

CA_KEY="$CA_DIR/ca.key"
CA_CRT="$CA_DIR/ca.crt"
CA_SRL="$CA_DIR/ca.srl"

# ------------------------------------------------------------------------------
# 1. 生成或复用内网根 CA（仅留存于 <out>/ca/）
# ------------------------------------------------------------------------------
if [[ "$AGENT_ONLY" -eq 1 ]]; then
  if [[ ! -f "$CA_KEY" || ! -f "$CA_CRT" ]]; then
    echo "[ERROR] --agent-only 模式下未找到现有 CA: $CA_CRT / $CA_KEY" >&2
    exit 1
  fi
  chmod 600 "$CA_KEY"
  echo "[INFO] 复用现有内网根 CA: $CA_CRT"
elif [[ -f "$CA_KEY" && -f "$CA_CRT" && "$FORCE" -eq 0 ]]; then
  chmod 600 "$CA_KEY"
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
  chmod 600 "$CA_KEY"
  openssl req -x509 -new -nodes -key "$CA_KEY" -sha256 -days "$CA_DAYS" \
    -config "$TMP_DIR/ca.cnf" -out "$CA_CRT"
  chmod 644 "$CA_CRT"
  echo "[OK]   根 CA 已生成: $CA_CRT"
fi

# ------------------------------------------------------------------------------
# 2. 生成 Ops-MCP Hub 服务端证书与 Ed25519 能力签名密钥对（<out>/hub/）
# ------------------------------------------------------------------------------
HUB_CA_CRT="$HUB_DIR/ca.crt"
HUB_KEY="$HUB_DIR/hub.key"
HUB_CRT="$HUB_DIR/hub.crt"
HUB_ED25519_KEY="$HUB_DIR/hub_ed25519.key"
HUB_ED25519_PUB="$HUB_DIR/hub_ed25519.pub"
HUB_ED25519_PUB_B64="$HUB_DIR/hub_ed25519.pub.b64"

if [[ "$AGENT_ONLY" -eq 0 ]]; then
  cp -f "$CA_CRT" "$HUB_CA_CRT"
  chmod 644 "$HUB_CA_CRT"

  if [[ -f "$HUB_KEY" && -f "$HUB_CRT" && "$FORCE" -eq 0 ]]; then
    chmod 600 "$HUB_KEY"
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
    chmod 600 "$HUB_KEY"
    openssl req -new -key "$HUB_KEY" \
      -subj "/O=${ORG_NAME}/OU=Ops-MCP Hub/CN=lan-ops-mcp-hub" \
      -out "$TMP_DIR/hub.csr"

    openssl x509 -req -in "$TMP_DIR/hub.csr" \
      -CA "$CA_CRT" -CAkey "$CA_KEY" -CAcreateserial -CAserial "$CA_SRL" \
      -out "$HUB_CRT" -days "$LEAF_DAYS" -sha256 \
      -extfile "$TMP_DIR/hub_ext.cnf" >/dev/null 2>&1

    chmod 600 "$HUB_KEY"
    chmod 644 "$HUB_CRT"
    openssl verify -CAfile "$HUB_CA_CRT" "$HUB_CRT"
    echo "[OK]   Hub 服务端证书已生成: $HUB_CRT (SAN: ${SAN_LINE})"
  fi

  # 2b. 生成或复用 Hub Ed25519 能力签名密钥对
  # 私钥 hub_ed25519.key (600) 仅放 <out>/hub/；公钥 PEM 与原始 32 字节 base64 同步分发至 Agent
  if [[ -f "$HUB_ED25519_KEY" && "$FORCE" -eq 0 ]]; then
    chmod 600 "$HUB_ED25519_KEY"
    echo "[INFO] 检测到已有 Hub Ed25519 签名私钥，直接复用（如需重建请传 --force）: $HUB_ED25519_KEY"
  else
    echo "[INFO] 生成 Hub Ed25519 能力签名密钥对..."
    openssl genpkey -algorithm ED25519 -out "$HUB_ED25519_KEY"
    chmod 600 "$HUB_ED25519_KEY"
  fi

  if [[ ! -f "$HUB_ED25519_PUB" || "$FORCE" -eq 1 ]]; then
    openssl pkey -in "$HUB_ED25519_KEY" -pubout -out "$HUB_ED25519_PUB"
    chmod 644 "$HUB_ED25519_PUB"
  fi

  if [[ ! -f "$HUB_ED25519_PUB_B64" || "$FORCE" -eq 1 ]]; then
    # Ed25519 SubjectPublicKeyInfo DER 为固定 44 字节（12 字节 ASN.1 头 + 32 字节原始公钥）
    openssl pkey -in "$HUB_ED25519_KEY" -pubout -outform DER | tail -c 32 | base64 | tr -d '\r\n' > "$HUB_ED25519_PUB_B64"
    printf '\n' >> "$HUB_ED25519_PUB_B64"
    chmod 644 "$HUB_ED25519_PUB_B64"
  fi
  echo "[OK]   Hub Ed25519 密钥对已就绪: $HUB_ED25519_KEY (0600), $HUB_ED25519_PUB, $HUB_ED25519_PUB_B64"
else
  # --agent-only 模式下若存在 hub_ed25519.pub 但缺少 .b64，自动补齐派生
  if [[ -f "$HUB_ED25519_PUB" && ! -f "$HUB_ED25519_PUB_B64" ]]; then
    openssl pkey -pubin -in "$HUB_ED25519_PUB" -outform DER | tail -c 32 | base64 | tr -d '\r\n' > "$HUB_ED25519_PUB_B64"
    printf '\n' >> "$HUB_ED25519_PUB_B64"
    chmod 644 "$HUB_ED25519_PUB_B64"
  fi
fi

# ------------------------------------------------------------------------------
# 3. 为每个 host_id 生成端侧 Agent 客户端证书并同步 Hub Ed25519 公钥
# ------------------------------------------------------------------------------
for host_id in "${HOST_IDS[@]}"; do
  # 校验 host_id 合法性（字母、数字、点、短横线、下划线，禁止路径穿越）
  if [[ ! "$host_id" =~ ^[a-zA-Z0-9._-]+$ || "$host_id" == "." || "$host_id" == ".." ]]; then
    echo "[ERROR] 非法的 host_id: '$host_id'（仅允许字母、数字、点、短横线、下划线）" >&2
    exit 1
  fi

  AGENT_HOST_DIR="$AGENTS_DIR/$host_id"
  mkdir -p "$AGENT_HOST_DIR"
  chmod 700 "$AGENT_HOST_DIR"

  AGENT_CA_CRT="$AGENT_HOST_DIR/ca.crt"
  AGENT_KEY="$AGENT_HOST_DIR/agent.key"
  AGENT_CRT="$AGENT_HOST_DIR/agent.crt"

  cp -f "$CA_CRT" "$AGENT_CA_CRT"
  chmod 644 "$AGENT_CA_CRT"

  # 同步复制 Hub Ed25519 公钥（PEM + 原始 32 字节 base64）至每个 Agent 目录（绝不复制私钥）
  if [[ -f "$HUB_ED25519_PUB" ]]; then
    cp -f "$HUB_ED25519_PUB" "$AGENT_HOST_DIR/hub_ed25519.pub"
    chmod 644 "$AGENT_HOST_DIR/hub_ed25519.pub"
  fi
  if [[ -f "$HUB_ED25519_PUB_B64" ]]; then
    cp -f "$HUB_ED25519_PUB_B64" "$AGENT_HOST_DIR/hub_ed25519.pub.b64"
    chmod 644 "$AGENT_HOST_DIR/hub_ed25519.pub.b64"
  fi

  if [[ -f "$AGENT_KEY" && -f "$AGENT_CRT" && "$FORCE" -eq 0 ]]; then
    chmod 600 "$AGENT_KEY"
    echo "[INFO] 检测到已有 Agent 证书，跳过生成（已同步 Ed25519 公钥）: $AGENT_CRT"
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
  chmod 600 "$AGENT_KEY"
  openssl req -new -key "$AGENT_KEY" \
    -subj "/O=${ORG_NAME}/OU=Ops-Agent/CN=${host_id}" \
    -out "$TMP_DIR/agent_${host_id}.csr"

  openssl x509 -req -in "$TMP_DIR/agent_${host_id}.csr" \
    -CA "$CA_CRT" -CAkey "$CA_KEY" -CAcreateserial -CAserial "$CA_SRL" \
    -out "$AGENT_CRT" -days "$LEAF_DAYS" -sha256 \
    -extfile "$TMP_DIR/agent_${host_id}_ext.cnf" >/dev/null 2>&1

  chmod 600 "$AGENT_KEY"
  chmod 644 "$AGENT_CRT"
  openssl verify -CAfile "$AGENT_CA_CRT" "$AGENT_CRT"
  echo "[OK]   Agent 客户端证书已生成: $AGENT_CRT (CN=${host_id})"
done

echo ""
echo "=============================================================================="
echo "PKI 证书与 Ed25519 能力签名密钥分层生成完毕，输出根目录: $OUT_DIR"
echo "  - CA 根目录 (仅留存离线签发机):     $CA_DIR"
if [[ "$AGENT_ONLY" -eq 0 ]]; then
  echo "  - Hub 挂载目录 (mTLS + Ed25519):    $HUB_DIR"
fi
echo "  - Agent 隔离目录 (含 Ed25519 公钥): $AGENTS_DIR/<host_id>/"
echo ""
echo "安全提示："
echo "  1. 严禁将 ca/ (含 ca.key)、agents/ 或 hub_ed25519.key 泄露至非授权主机或提交至 Git 仓库。"
echo "  2. SMB 分发 agents/<host_id>/ 时应配置按计算机账号 (<DOMAIN>\\<HOST>$) 的最小 NTFS/SMB ACL，"
echo "     并在 GPO 安装脚本启用 -RemoveSourceKeyAfterInstall 于落盘后自动清理源端私钥。"
echo "  3. 中期建议演进至企业 SCEP / EST (RFC 7030) 或 AD CS Auto-Enrollment，由端侧本地生成私钥。"
echo "=============================================================================="
