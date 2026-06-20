import json
import time
import os

def send_alert(message):

    print("🚨 ALERT FUNCTION CALLED:", message)

    os.makedirs("logs", exist_ok=True)

    data = {
        "message": message,
        "timestamp": time.time()
        
    }

    with open("logs/alerts.json", "a") as f:
        f.write(json.dumps(data) + "\n")

    print("💾 ALERT WRITTEN TO JSON")