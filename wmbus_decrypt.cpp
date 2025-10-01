// wmbus_decrypt.cpp
//program to decrypt wireless m bus telegram the AES=128 byte key

#include <bits/stdc++.h>
#include <openssl/evp.h>
#include <openssl/aes.h>

//aliases for clarity
using u8 = uint8_t;
using Bytes = std::vector<u8>;

//from hexstring remove whitespace
static std::string CLEAN_HEX(const std::string &s){
    std::string out;
    for(char c: s) if(!isspace((unsigned char)c)) out.push_back(c);
    return out;
}

// converting hexstring to byte vecotr
static Bytes hexToBytes(const std::string &hex){
    std::string s = CLEAN_HEX(hex);
    if(s.size() % 2) throw std::runtime_error("Odd hex length");
    Bytes out; out.reserve(s.size()/2);
    for(size_t i=0;i<s.size(); i+=2){
        unsigned int b;
        if(sscanf(s.substr(i,2).c_str(), "%02x", &b) != 1) throw std::runtime_error("Invalid hex");
        out.push_back((u8)b);
    }
    return out;
}

//now here converting byte vector to uppercase hex string
static std::string bytesToHex(const Bytes &b){
    std::ostringstream oss;
    oss << std::hex << std::uppercase;
    for(u8 x: b){
        oss.width(2); oss.fill('0'); oss << (int)x;
    }
    return oss.str();
}

//print bytes in hex
static void printHexLine(const Bytes &b){
    for(u8 x: b) printf("%02X ", x);
    printf("\n");
}

//AES-128-CBC decryption using openssl
bool aes128_cbc_decrypt(const Bytes &key, const Bytes &iv, const Bytes &cipher, Bytes &plain){
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if(!ctx) return false;
    if(1 != EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), nullptr, key.data(), iv.data())){
        EVP_CIPHER_CTX_free(ctx); return false;
    }
    //allocating buffer for plaintext 
    plain.assign(cipher.size() + AES_BLOCK_SIZE, 0);
    int outlen=0, tmplen=0;
    //decryption of the main part 
    if(1 != EVP_DecryptUpdate(ctx, plain.data(), &outlen, cipher.data(), (int)cipher.size())){
        EVP_CIPHER_CTX_free(ctx); return false;
    }
     //decryption of the final part
    if(1 != EVP_DecryptFinal_ex(ctx, plain.data()+outlen, &tmplen)){
        EVP_CIPHER_CTX_free(ctx); return false;
    }
    outlen += tmplen;
    plain.resize(outlen);  //using trim buffering
    EVP_CIPHER_CTX_free(ctx);
    return true;
}

int main(){
    try{
        //AES key hex string
        const std::string key_hex = "4255794d3dccfd46953146e701b7db68";
        const std::string telegram_hex =
        "a144c5142785895070078c20607a9d00902537ca231fa2da5889Be8df367"
        "3ec136aeBfB80d4ce395Ba98f6B3844a115e4Be1B1c9f0a2d5ffBB92906aa388deaa"
        "82c929310e9e5c4c0922a784df89cf0ded833Be8da996eB5885409B6c9867978dea"
        "24001d68c603408d758a1e2B91c42eBad86a9B9d287880083BB0702850574d7B51"
        "e9c209ed68e0374e9B01feBfd92B4cB9410fdeaf7fB526B742dc9a8d0682653";
       // convert the key and telegram from hex to byte array
        Bytes key = hexToBytes(key_hex);
        Bytes frame = hexToBytes(telegram_hex);
        //this is for sanity check
        if(key.size() != 16) { fprintf(stderr,"Key must be 16 bytes\n"); return 1; }
        if(frame.size() < 20) { fprintf(stderr,"Frame too short\n"); return 1; }

        //find the unencrypted marker 0x2F 0x2F in the raw frame.
        //The ciphertext typically starts immediately after the first occurrence of 0x2F 0x2F.
        size_t marker_pos = SIZE_MAX;
        for(size_t i=0;i+1<frame.size();++i){
            if(frame[i] == 0x2F && frame[i+1] == 0x2F){ marker_pos = i; break; }
        }
        if(marker_pos == SIZE_MAX){
            // If marker not present,fallback to common offset.
            marker_pos = 15; //enc_start= 17
            fprintf(stderr,"Warning: 0x2F 0x2F marker not found in raw frame. Falling back to common offsets.\n");
        }

        size_t enc_start = marker_pos + 2;
        if(enc_start >= frame.size()){ fprintf(stderr,"No ciphertext present after marker\n"); return 1; }

        //build IV according OMS/EN13757 mode 5 specification:
        size_t off_M = 2;             //manufacturer (2 bytes)
        size_t off_id = 4;           //Identification number (4 bytes)
        size_t off_version = 8;      // Version
        size_t off_devtype = 9;      //Device type
        size_t off_access = 11;      //Access number

        // validate if indexes exist
        if(frame.size() <= off_access){
            fprintf(stderr,"Frame too short for expected header offsets\n"); return 1;
        }

        Bytes iv;
        iv.reserve(16);
        iv.push_back(frame[off_M]);
        iv.push_back(frame[off_M+1]);
        for(size_t i=0;i<4;i++) iv.push_back(frame[off_id + i]);
        iv.push_back(frame[off_version]);
        iv.push_back(frame[off_devtype]);
        u8 acc = frame[off_access];
        for(int i=0;i<8;i++) iv.push_back(acc);

        //extract ciphertext bytes
        Bytes cipher(frame.begin()+enc_start, frame.end());
        if(cipher.empty()){ fprintf(stderr,"Ciphertext empty\n"); return 1; }

        // warn if the ciphertext length is not aligned with AES block size
        if(cipher.size() % 16 != 0) {
            fprintf(stderr,"Warning: ciphertext length %zu not multiple of 16. Attempting decrypt.\n", cipher.size());
        }

        //Decrypt the ciphertext
        Bytes plain;
        bool ok = aes128_cbc_decrypt(key, iv, cipher, plain);
        if(!ok){
            fprintf(stderr,"Decryption failed (wrong key/IV or corrupt ciphertext)\n");
            // Print key/iv/cipher for debugging
            printf("Key: %s\n", key_hex.c_str());
            printf("IV: %s\n", bytesToHex(iv).c_str());
            printf("Cipher (hex):\n"); printHexLine(cipher);
            return 2;
        }

        //verify the Decrypted data starts with 0x2F 0X2F
        if(plain.size() >= 2 && plain[0] == 0x2F && plain[1] == 0x2F){
            Bytes app(plain.begin()+2, plain.end());
            // Remove trailing 0x2F padding bytes
            while(!app.empty() && app.back() == 0x2F) app.pop_back();
        //print the result of decrypted data
            printf("=== SUCCESS: Decrypted application payload ===\n");
            printf("IV used: %s\n", bytesToHex(iv).c_str());
            printf("Application payload (hex):\n"); printHexLine(app);
            printf("Application payload (ASCII printable):\n");
            for(u8 c: app) putchar(isprint(c)?c:'.');
            putchar('\n');
            return 0;
        } else {
            //print else verification failed
            fprintf(stderr,"Decryption verification failed: decrypted data does not start with 0x2F 0x2F\n");
            printf("IV used: %s\n", bytesToHex(iv).c_str());
            printf("Decrypted raw (hex):\n"); printHexLine(plain);
            return 3;
        }

    } catch(const std::exception &e){
        fprintf(stderr,"Error: %s\n", e.what());
        return 1;
    }
}
