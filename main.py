"""Generate synthetic auth.log file for testing."""

import random
from datetime import datetime, timedelta
from pathlib import Path


USERS = ['root', 'admin', 'ubuntu', 'user', 'test', 'oracle', 'postgres']
NORMAL_IPS = ['192.168.1.50', '10.0.0.15', '172.16.0.10']
ATTACKER_IPS = ['185.220.101.45', '45.142.212.61', '103.45.78.122']


def generate_log_line(timestamp: datetime, ip: str, user: str) -> str:
    ts = timestamp.strftime("%b %d %H:%M:%S")
    return (f"{ts} server sshd[{random.randint(1000, 99999)}]: "
            f"Failed password for invalid user {user} from {ip} "
            f"port {random.randint(30000, 65000)} ssh2")


def generate_sample(output_path: Path, num_lines: int = 500) -> None:
    """Generate a mix of normal and attack failed login entries."""
    lines = []
    base_time = datetime.now() - timedelta(hours=2)

    for _ in range(num_lines):
        if random.random() < 0.3:
            ip = random.choice(NORMAL_IPS)
            user = random.choice(USERS)
            base_time += timedelta(seconds=random.randint(30, 300))
        else:
            ip = random.choice(ATTACKER_IPS)
            user = random.choice(USERS)
            base_time += timedelta(seconds=random.randint(1, 10))

        lines.append(generate_log_line(base_time, ip, user))

    output_path.write_text('\n'.join(lines))
    print(f"Generated {num_lines} log entries to {output_path}")


if __name__ == "__main__":
    output = Path(__file__).parent / "sample_auth.log"
    generate_sample(output, num_lines=500)