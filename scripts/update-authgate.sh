set -e

START_TIME=$(date +%s)


LOG_DIR=$(mktemp -d)
LOG_FILE="$LOG_DIR/authgate_update_$(date +%Y%m%d-%H%M%S).log"

exec > >(tee -a "$LOG_FILE") 2>&1

echo "Logging all operations to $LOG_FILE"

SCRIPT_DIR=$(dirname "$(readlink -f "$0")")
SOURCE_DIR=$(dirname "$SCRIPT_DIR")  # Parent directory of scripts is the project root

if [ $# -ne 1 ]; then
    echo "Error: Target deployment directory not provided"
    echo "Usage: $0 /path/to/existing/deployment"
    exit 1
fi

TARGET_DIR=$(realpath "$1")

echo "=========================================================="
echo "Authgate Selfhosted Update Script"
echo "=========================================================="
echo "Source directory: $SOURCE_DIR"
echo "Target deployment: $TARGET_DIR"
echo

if [ "$SOURCE_DIR" = "$TARGET_DIR" ]; then
    echo "Error: Cannot run update script from within the deployment directory"
    echo "Please download the new Authgate version to a separate location and run:"
    echo "  cd /path/to/new/authgate-source"
    echo "  ./scripts/update-authgate.sh $TARGET_DIR"
    exit 1
fi

if [ ! -d "$TARGET_DIR" ]; then
    echo "Error: Target directory does not exist: $TARGET_DIR"
    exit 1
fi

if [ ! -f "$TARGET_DIR/docker/docker-compose.yaml" ]; then
    echo "Error: Target directory does not appear to be a valid Authgate deployment"
    echo "Missing docker/docker-compose.yaml"
    exit 1
fi

echo "Step 1: Stopping running containers (preserving volumes)..."
cd "$TARGET_DIR/docker"
if ! docker compose down --volumes=false; then
    echo "Error: Failed to stop containers properly. Exiting..."
    exit 1
fi

echo "Step 2: Verifying .env file exists..."
if [ ! -f "$TARGET_DIR/docker/.env" ]; then
    echo "Error: .env file not found in $TARGET_DIR/docker/"
    exit 1
fi

echo "Step 3: Determining data paths..."

POSTGRES_DATA_PATH=$(grep POSTGRES_DATA_PATH "$TARGET_DIR/docker/.env" | cut -d '=' -f2)

if [ -z "$POSTGRES_DATA_PATH" ]; then
    echo "Error: Failed to determine PostgreSQL data path from .env file"
    exit 1
fi

if [[ "$POSTGRES_DATA_PATH" != /* ]]; then
    POSTGRES_DATA_PATH="${POSTGRES_DATA_PATH#./}"
    
    POSTGRES_DATA_FULL_PATH="$TARGET_DIR/docker/$POSTGRES_DATA_PATH"
else
    POSTGRES_DATA_FULL_PATH="$POSTGRES_DATA_PATH"
fi

echo "PostgreSQL data path: $POSTGRES_DATA_FULL_PATH"

if [ ! -d "$POSTGRES_DATA_FULL_PATH" ]; then
    echo "Error: PostgreSQL data directory not found at $POSTGRES_DATA_FULL_PATH"
    echo "Ensure your database data path is correct in the .env file"
    exit 1
fi

REDIS_DATA_PATH=$(grep REDIS_DATA_PATH "$TARGET_DIR/docker/.env" | cut -d '=' -f2)

if [ -z "$REDIS_DATA_PATH" ]; then
    echo "Error: Failed to determine Redis data path from .env file"
    exit 1
fi

if [[ "$REDIS_DATA_PATH" != /* ]]; then
    REDIS_DATA_PATH="${REDIS_DATA_PATH#./}"
    
    REDIS_DATA_FULL_PATH="$TARGET_DIR/docker/$REDIS_DATA_PATH"
else
    REDIS_DATA_FULL_PATH="$REDIS_DATA_PATH"
fi

echo "Redis data path: $REDIS_DATA_FULL_PATH"

if [ ! -d "$REDIS_DATA_FULL_PATH" ]; then
    echo "Error: Redis data directory not found at $REDIS_DATA_FULL_PATH"
    echo "Ensure your Redis data path is correct in the .env file"
    exit 1
fi

FILE_STORAGE_PATH=$(grep FILE_STORAGE_PATH "$TARGET_DIR/docker/.env" | cut -d '=' -f2)

if [ -z "$FILE_STORAGE_PATH" ]; then
    echo "Error: Failed to determine file storage path from .env file"
    exit 1
fi

if [[ "$FILE_STORAGE_PATH" != /* ]]; then
    FILE_STORAGE_PATH="${FILE_STORAGE_PATH#./}"
    
    FILE_STORAGE_FULL_PATH="$TARGET_DIR/docker/$FILE_STORAGE_PATH"
else
    FILE_STORAGE_FULL_PATH="$FILE_STORAGE_PATH"
fi

echo "File storage path: $FILE_STORAGE_FULL_PATH"

if [ ! -d "$FILE_STORAGE_FULL_PATH" ]; then
    echo "Error: File storage directory not found at $FILE_STORAGE_FULL_PATH"
    echo "Ensure your file storage path is correct in the .env file"
    exit 1
fi

echo "Step 4: Creating backup of critical data..."
BACKUP_DIR=$(mktemp -d)
echo "Using backup directory: $BACKUP_DIR"

if [ -d "$POSTGRES_DATA_FULL_PATH" ]; then
    echo "Backing up PostgreSQL data to $BACKUP_DIR/postgres-data/"
    mkdir -p "$BACKUP_DIR/postgres-data"
    cp -a "$POSTGRES_DATA_FULL_PATH/." "$BACKUP_DIR/postgres-data/"
else
    echo "Error: No PostgreSQL data found to backup at $POSTGRES_DATA_FULL_PATH"
    echo "Ensure your database data path is correct in the .env file"
    exit 1
fi

if [ -d "$REDIS_DATA_FULL_PATH" ]; then
    echo "Backing up Redis data to $BACKUP_DIR/redis-data/"
    mkdir -p "$BACKUP_DIR/redis-data"
    cp -a "$REDIS_DATA_FULL_PATH/." "$BACKUP_DIR/redis-data/"
else
    echo "Error: No Redis data found to backup at $REDIS_DATA_FULL_PATH"
    echo "Ensure your Redis data path is correct in the .env file"
    exit 1
fi

if [ -d "$FILE_STORAGE_FULL_PATH" ]; then
    echo "Backing up uploaded files to $BACKUP_DIR/uploaded-files/"
    mkdir -p "$BACKUP_DIR/uploaded-files"
    cp -a "$FILE_STORAGE_FULL_PATH/." "$BACKUP_DIR/uploaded-files/"
else
    echo "Note: No uploaded files directory found at $FILE_STORAGE_FULL_PATH (skipping backup)"
fi

if [ -d "$TARGET_DIR/docker/ssl" ]; then
    echo "Backing up docker/ssl directory to $BACKUP_DIR/ssl/"
    mkdir -p "$BACKUP_DIR/ssl"
    cp -a "$TARGET_DIR/docker/ssl/." "$BACKUP_DIR/ssl/"
fi

echo "Backing up environment file to $BACKUP_DIR/"
cp "$TARGET_DIR/docker/.env" "$BACKUP_DIR/.env"

echo "Critical data backed up to $BACKUP_DIR"
echo "If something goes wrong, you can restore from this location"

echo "Step 5: Removing old files while preserving data..."

NORM_POSTGRES_PATH=$(realpath -m "$POSTGRES_DATA_FULL_PATH")
NORM_REDIS_PATH=$(realpath -m "$REDIS_DATA_FULL_PATH")
NORM_FILE_STORAGE_PATH=$(realpath -m "$FILE_STORAGE_FULL_PATH")
NORM_ENV_PATH=$(realpath -m "$TARGET_DIR/docker/.env")
NORM_SSL_PATH=$(realpath -m "$TARGET_DIR/docker/ssl")

echo "Preserving:"
echo "- PostgreSQL data: $NORM_POSTGRES_PATH"
echo "- Redis data: $NORM_REDIS_PATH"
echo "- Uploaded files: $NORM_FILE_STORAGE_PATH"
echo "- Environment file: $NORM_ENV_PATH"
echo "- SSL certificates: $NORM_SSL_PATH"

should_preserve() {
    local path=$(realpath -m "$1")
    
    if [[ "$path" == "$NORM_POSTGRES_PATH"* ]]; then
        return 0 # True, preserve
    fi
    
    if [[ "$path" == "$NORM_REDIS_PATH"* ]]; then
        return 0 # True, preserve
    fi
    
    if [[ "$path" == "$NORM_FILE_STORAGE_PATH"* ]]; then
        return 0 # True, preserve
    fi
    
    if [[ "$path" == "$NORM_ENV_PATH" ]]; then
        return 0 # True, preserve
    fi
    
    if [[ -d "$NORM_SSL_PATH" && "$path" == "$NORM_SSL_PATH"* ]]; then
        return 0 # True, preserve
    fi
    
    if [[ "$NORM_POSTGRES_PATH" == "$path"* ]] || [[ "$NORM_REDIS_PATH" == "$path"* ]] || [[ "$NORM_FILE_STORAGE_PATH" == "$path"* ]] || [[ "$NORM_ENV_PATH" == "$path"* ]] || [[ -d "$NORM_SSL_PATH" && "$NORM_SSL_PATH" == "$path"* ]]; then
        return 0 # True, preserve parent directories
    fi
    
    return 1 # False, don't preserve
}

echo "Removing old files (excluding PostgreSQL data, Redis data, uploaded files, .env files, docker/ssl, and their parent directories)..."

find "$TARGET_DIR" -depth -mindepth 1 | while read item; do
    if should_preserve "$item"; then
        echo "Preserving: $item"
    else
        echo "Removing: $item"
        rm -rf "$item"
    fi
done

echo "Step 6: Copying new files to deployment directory..."
mkdir -p "$TARGET_DIR"

echo "Copying all files from $SOURCE_DIR to $TARGET_DIR (excluding scripts directory)"
cd "$SOURCE_DIR"
find . -type f -not -path "./scripts/*" -not -path "*/\.*" | while read file; do
    dir=$(dirname "$file")
    if [ "$dir" != "." ]; then
        mkdir -p "$TARGET_DIR/$dir"
    fi
    
    src_file="$SOURCE_DIR/${file#./}"
    target_file="$TARGET_DIR/${file#./}"
    
    if should_preserve "$target_file"; then
        echo "Skipping copy to preserve: $target_file"
    else
        echo "Copying: $src_file -> $target_file"
        cp "$src_file" "$target_file"
    fi
done

echo "Step 7: Running environment migration..."
echo "Step 7.1: Setting up temporary Python virtual environment..."
cd "$SCRIPT_DIR"
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install passlib[bcrypt]

python setup_env.py --target-dir "$TARGET_DIR"

deactivate
echo "Removing temporary virtual environment..."
rm -rf .venv

echo "Step 8: Rebuilding images and restarting containers..."
cd "$TARGET_DIR/docker"
if ! docker compose build; then
    echo "Error: Failed to build Docker images"
    exit 1
fi

if ! docker compose up -d; then
    echo "Error: Failed to start containers"
    exit 1
fi

END_TIME=$(date +%s)
ELAPSED_TIME=$((END_TIME - START_TIME))
HOURS=$((ELAPSED_TIME / 3600))
MINUTES=$(( (ELAPSED_TIME % 3600) / 60 ))
SECONDS=$((ELAPSED_TIME % 60))

echo "=========================================================="
echo "Authgate update completed successfully in ${HOURS}h ${MINUTES}m ${SECONDS}s!"
echo "Backup of original data available at: $BACKUP_DIR"
echo "You can remove this backup once you've verified everything works"
echo "==========================================================" 
