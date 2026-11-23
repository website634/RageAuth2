import subprocess
import sys


def check_rq_process():
    try:
        result = subprocess.run(
            ["pgrep", "-f", "rq"], capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            pids = result.stdout.strip().split("\n")
            print(f"✅ RQ worker is running (PID(s): {", ".join(pids)})")
            return True
        else:
            print("❌ No RQ worker process found")
            return False
    except subprocess.TimeoutExpired:
        print("❌ Health check timed out while searching for RQ process")
        return False
    except Exception as e:
        print(f"❌ Error checking RQ process: {e}")
        return False


def main():
    print("🔍 Checking RQ worker health...")
    if check_rq_process():
        print("🟢 Health check passed: RQ worker is running")
        sys.exit(0)
    else:
        print("🔴 Health check failed: RQ worker is not running")
        sys.exit(1)


if __name__ == "__main__":
    main()
