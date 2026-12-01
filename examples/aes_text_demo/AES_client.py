import socket 
from cryptography.Cipher import AES
import base64

KEY = b'12345678901234567890123456789012' #32 bytes key for AES-256
IV=b'1234567890123456' #16 bytes IV for AES

def encrypt_message(message):
    cipher = AES.new(KEY, AES.MODE_CBC, IV)
    encrypted = cipher.encrypt((message.encode('utf-8')))
    return base64.b64encode(encrypted).decode('utf-8')

#Create TCP socket
client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client_socket.connect(('localhost', 5000))
message = input("Enter 16 bytes message to send: ")
encrypted_msg = encrypt_message(message)
print(f"Encrypted message sent by client: {encrypted_msg}")
client_socket.sendall(encrypted_msg.encode('utf-8'))
client_socket.close()