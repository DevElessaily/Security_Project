import socket 
from Crypto.Cipher import AES
import base64

KEY = b'12345678901234567890123456789012' #32 bytes key for AES-256
IV=b'1234567890123456' #16 bytes IV for AES

def decrypt_message(enc_msg):
  encrypted_data = base64.b64decode(enc_msg)
  cipher = AES.new(KEY, AES.MODE_CBC, IV)
  decrypted= cipher.decrypt(encrypted_data)
  return decrypted.decode('utf-8')#NO padding removal 


#Create TCP socket
server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)#Bind the socket to a specific address and port

server_socket.bind(('localhost', 5000))#Listen for incoming connections
server_socket.listen(1)
print("Server is listening on port 5000...")
conn,addr = server_socket.accept()
print(f"Connection established with {addr}")
data = conn.recv(1024).decode('utf-8')
print(f"Encrypted data recieved by server is: {data.decode('utf-8')}")
decrypted_text = decrypt_message(data.decode('utf-8'))
print (f"After decryption message is: {decrypted_text}")

conn.close()
server_socket.close()