# Embedded Systems Development Internship – W-MBus Telegram Decryption

## 📌 Overview
This project implements the **decryption of a Wireless M-Bus (W-MBus) telegram** according to the **Open Metering System (OMS) Volume 2** specification (Security Mode 5).  
The C++ code is **modular, well-structured, and handles invalid inputs or errors gracefully**.

- **Input:**  
  - A raw W-MBus encrypted telegram (hex format)  
  - A 16-byte AES-128 key (hex format)  

- **Process:**  
  - Extracts metadata (manufacturer, identification number, version, device type, access number)  
  - Builds Initialization Vector (IV) per OMS Volume 2  
  - Decrypts payload using **AES-128 CBC mode**  

- **Output:**  
  - The decrypted telegram payload, shown in **hex** and **ASCII human-readable form**  

---

## 🧩 W-MBus Telegram Structure
1. **Header (unencrypted):**  
   - Manufacturer (2 bytes, little endian)  
   - Identification number (4 bytes, little endian)  
   - Version (1 byte)  
   - Device type (1 byte)  
   - Access number (1 byte)  

2. **Marker:** Two bytes `0x2F 0x2F` indicating start of encrypted data  

3. **Encrypted Payload:** Ciphertext after the marker (multiple of 16 bytes)  

---

## 🔑 AES-128 Decryption Steps (OMS Mode 5)
1. Convert AES key from hex → 16 bytes  
2. Build **IV (Initialization Vector)**:  
IV[0..1] = Manufacturer (little endian)  
IV[2..5] = Identification number (little endian)  
IV[6] = Version  
IV[7] = Device type  
IV[8..15] = Access number (repeated 8 times)  
3. Extract ciphertext (bytes after `0x2F 0x2F`)  
4. Decrypt with AES-128 CBC (key + IV)  
5. Check plaintext starts with `0x2F 0x2F`  
6. Strip marker and padding → remaining = decrypted payload  

---

## ⚙️ Requirements
- **C++17 compiler** (`g++` recommended)  
- **OpenSSL library** (for AES functions)  
- Runs on Windows, Linux, or macOS  

---

## 🖥️ Windows (MSYS2 Setup)
pacman -Syu  
pacman -S mingw-w64-x86_64-gcc mingw-w64-x86_64-openssl  
cd /c/Users/ashutosh/OneDrive/Documents/Desktop/internship\ prog  
g++ -std=c++17 wmbus_decrypt.cpp -lcrypto -o wmbus_decrypt.exe  
./wmbus_decrypt.exe  

---

## 📂 Files in Repo
wmbus_decrypt.cpp   → C++ implementation  
README.md           → Documentation  

---

## 🧪 Example
**AES Key (sample):**  
4255794d3dccfd46953146e701b7db68  

**Encrypted Telegram (truncated):**  
a144c5142785895070078c20607a9d00902537ca231fa2da5889be8df367...  

**Program Output (example):**  
=== SUCCESS: Decrypted application payload ===  
IV used: 14430012345678100101010101010101  
Application payload (hex):  
2F 2F 0C 78 56 34 ...  
Application payload (ASCII printable):  
../xV4...  

---

## 📑 References
- OMS Specification Volume 2: Link  
- W-MBus validator: https://wmbusmeters.org
