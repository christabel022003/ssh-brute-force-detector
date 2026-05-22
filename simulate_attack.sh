
LOG_FILE="samples/sample_auth.log"
ATTACKER_IP="185.220.101.45"
USERS=("root" "admin" "oracle" "postgres" "mysql" "ubuntu" "test")


COUNT=${1:-5}

echo "Simulating $COUNT failed login attempts from $ATTACKER_IP..."

for i in $(seq 1 $COUNT); do
   
    USER="${USERS[$RANDOM % ${#USERS[@]}]}"
   
    PID=$((RANDOM + 10000))
    
    PORT=$((RANDOM % 30000 + 30000))
  
    TIMESTAMP=$(date '+%b %d %H:%M:%S')

    echo "$TIMESTAMP server sshd[$PID]: Failed password for invalid user $USER from $ATTACKER_IP port $PORT ssh2" >> "$LOG_FILE"

    echo "  [$i/$COUNT] Sent: user=$USER"

  
    sleep 0.3
done

echo "Done! Check watch mode terminal for alerts."