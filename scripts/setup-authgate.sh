set -e

START_TIME=$(date +%s)

LOG_DIR=$(mktemp -d)
LOG_FILE="$LOG_DIR/authgate_setup_$(date +%Y%m%d-%H%M%S).log"

exec > >(tee -a "$LOG_FILE") 2>&1

echo "Logging all operations to $LOG_FILE"

if [ "$(id -u)" -ne 0 ]; then
    echo "This script must be run as root"
    exit 1
fi

SCRIPT_DIR=$(dirname "$(readlink -f "$0")")
PROJECT_ROOT=$(dirname "$SCRIPT_DIR")
cd "$PROJECT_ROOT"

echo "=========================================================="
echo "Authgate Selfhosted Setup Script"
echo "=========================================================="
echo

echo "=========================================================="
echo "Step 1: Installing required software..."
echo "=========================================================="
echo

echo "Step 1.1: Installing Docker..."

for pkg in docker.io docker-doc docker-compose podman-docker containerd runc; do apt-get remove $pkg; done

apt-get update
apt-get install -y \
    ca-certificates \
    curl \
    gnupg \
    lsb-release \
    python3 \
    python3-venv \
    python3-pip

sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc

echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian \
  $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

echo "Verifying Docker installation..."
docker --version

echo "Step 1.2: Docker Compose installed as plugin..."
docker compose version

echo "Step 1.3: Installing Certbot..."
apt-get install -y certbot

echo "=========================================================="
echo "Step 2: Setting up .env file..."
echo "=========================================================="
echo

echo "Step 2.1: Setting up temporary Python virtual environment..."
cd "$PROJECT_ROOT"
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install bcrypt

echo "Step 2.2: Running setup_env.py to configure environment variables..."
cd "$PROJECT_ROOT"
python "$SCRIPT_DIR/setup_env.py"

deactivate
echo "Removing temporary virtual environment..."
rm -rf .venv

echo "=========================================================="
echo "Step 3: Setting up SSL certificates..."
echo "=========================================================="
echo

DOMAIN_NAME=$(grep DOMAIN_NAME docker/.env | cut -d '=' -f2)

if [ -z "$DOMAIN_NAME" ]; then
    echo "DOMAIN_NAME not found in .env file."
    exit 1
fi

echo "Domain name: $DOMAIN_NAME"

mkdir -p "$PROJECT_ROOT/docker/ssl"

read -p "Enter your email address for Let's Encrypt notifications: " EMAIL

echo "Obtaining Let's Encrypt certificate for $DOMAIN_NAME..."
certbot certonly --standalone --agree-tos --email "$EMAIL" -d "$DOMAIN_NAME"

cp /etc/letsencrypt/live/$DOMAIN_NAME/fullchain.pem "$PROJECT_ROOT/docker/ssl/certificate.crt"
cp /etc/letsencrypt/live/$DOMAIN_NAME/privkey.pem "$PROJECT_ROOT/docker/ssl/certificate.key"

chmod 644 "$PROJECT_ROOT/docker/ssl/certificate.crt"
chmod 600 "$PROJECT_ROOT/docker/ssl/certificate.key"

echo "=========================================================="
echo "Step 4: Building Docker images..."
echo "=========================================================="
echo

cd "$PROJECT_ROOT/docker"
docker compose build

echo "=========================================================="
echo "Step 5: Starting Docker containers..."
echo "=========================================================="
echo

docker compose up -d

if [ -f "$SCRIPT_DIR/update-authgate.sh" ]; then
    rm "$SCRIPT_DIR/update-authgate.sh"
fi

END_TIME=$(date +%s)
ELAPSED_TIME=$((END_TIME - START_TIME))
HOURS=$((ELAPSED_TIME / 3600))
MINUTES=$(( (ELAPSED_TIME % 3600) / 60 ))
SECONDS=$((ELAPSED_TIME % 60))

echo "=========================================================="
echo "Authgate setup completed in ${HOURS}h ${MINUTES}m ${SECONDS}s!"
echo "Log file: $LOG_FILE"
echo "Your application should now be running at https://$DOMAIN_NAME"
echo "=========================================================="
