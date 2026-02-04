import logging
import subprocess
import time
import os
from datetime import datetime
import threading


failed_logins = {}

blocked_ips = {}


MAX_FAILED_ATTEMPTS = 6
FAILED_ATTEMPT_DURATION_THRESHOLD = 60  
BLOCK_DURATION = 60  
UNBLOCK_CHECK_INTERVAL = 10  

ALERT_LOG_FILE = "/var/log/snort/alert_fast.txt"
LOG_FILE = '/var/log/snort/Failed_Login.txt'

def setup_log_file():
    
    subprocess.run(['sudo', 'touch', LOG_FILE], check=True)
    subprocess.run(['sudo', 'chown', 'root:root', LOG_FILE], check=True)
    subprocess.run(['sudo', 'chmod', '600', LOG_FILE], check=True)

def block_ip(ip_address):
    logging.info(f"Blocking {ip_address} for {BLOCK_DURATION} seconds.")
    
    subprocess.run(['sudo', 'iptables', '-A', 'INPUT', '-s', ip_address, '-j', 'DROP'])
    
    
    blocked_ips[ip_address] = time.time() + BLOCK_DURATION
    print_blocked_ips()
    
    if ip_address in failed_logins:
        del failed_logins[ip_address]

def is_blocked(ip_address):
    
    return ip_address in blocked_ips

def handle_login_attempt(ip_address):
    
    if is_blocked(ip_address):
        logging.info(f"Login attempt from {ip_address} blocked.")
        return

    
    current_time = datetime.now()
    if ip_address in failed_logins:
        failed_logins[ip_address].append(current_time)
    else:
        failed_logins[ip_address] = [current_time]

    
    failed_logins[ip_address] = [timestamp for timestamp in failed_logins[ip_address]
                                 if (current_time - timestamp).total_seconds() <= FAILED_ATTEMPT_DURATION_THRESHOLD]

   
    if len(failed_logins[ip_address]) >= MAX_FAILED_ATTEMPTS:
        block_ip(ip_address)
        return

    logging.info(f"Failed login attempt from {ip_address}.")

def unblock_expired_ips():
    while True:
        current_time = time.time()
        for ip_address in list(blocked_ips.keys()):
            if current_time >= blocked_ips[ip_address]:
                try:
                    subprocess.run(['sudo', 'iptables', '-D', 'INPUT', '-s', ip_address, '-j', 'DROP'], check=True)
                    logging.info(f"Unblocked {ip_address}")
                    del blocked_ips[ip_address]
                    print_blocked_ips()
                except subprocess.CalledProcessError as e:
                    logging.error(f"Error unblocking IP {ip_address}: {e}")

        time.sleep(UNBLOCK_CHECK_INTERVAL)


def parse_alert_log(file_path):
    
    initial_position = os.path.getsize(file_path)

    while True:
        
        if not os.path.exists(file_path):
            time.sleep(5)
            continue

        
        current_position = os.path.getsize(file_path)

        
        with open(file_path, 'r') as file:
            start_position = initial_position if current_position - initial_position != 0 else 0
            if start_position == 0:
                continue
            else:
                file.seek(start_position)
                for line in file.readlines():
                    if "(smtp) unknown command" in line:
                        parts = line.strip().split(' [**] ')
                        if len(parts) >= 3:
                            timestamp = parts[0]
                            IPs = parts[2].split('{TCP}')[1]
                            srcIP = IPs.split(' -> ')[0]
                            source_ip = srcIP.split(':')[0]
                            handle_login_attempt(source_ip)

        initial_position = current_position

        time.sleep(5)  

def print_blocked_ips():
    formatted_ips = {ip: datetime.fromtimestamp(expiry_time).strftime('%m/%d-%H:%M:%S.%f') for ip, expiry_time in blocked_ips.items()}
    logging.info("Blocking IPs: %s", formatted_ips)

if __name__ == "__main__":
    setup_log_file()
    
    
    logging.basicConfig(filename=LOG_FILE, level=logging.INFO, format='%(asctime)s %(message)s')

    print_blocked_ips()
    current_time_microseconds = '%06d' % int((time.time() % 1) * 1000000)
    current_time = time.strftime('%m/%d-%H:%M:%S', time.localtime()) + '.' + current_time_microseconds
    logging.info("Time: %s", current_time)
    
    log_thread = threading.Thread(target=parse_alert_log, args=(ALERT_LOG_FILE,))
    unblock_thread = threading.Thread(target=unblock_expired_ips)

    log_thread.start()
    unblock_thread.start()

    log_thread.join()
    unblock_thread.join()
