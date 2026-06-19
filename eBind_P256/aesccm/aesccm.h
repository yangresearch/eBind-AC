#ifndef AESCCM_H
#define AESCCM_H

// #define DEBUG_INFO

int ccm_encrypt(unsigned char *plaintext, int plaintext_len,
    unsigned char *aad, int aad_len,
    unsigned char *key,
    unsigned char *iv,
    unsigned char *ciphertext,
    unsigned char *tag);

int ccm_decrypt(unsigned char *ciphertext, int ciphertext_len,
    unsigned char *aad, int aad_len,
    unsigned char *tag,
    unsigned char *key,
    unsigned char *iv,
    unsigned char *plaintext);

int PRF(unsigned char *plaintext, int plaintext_len,
    unsigned char *key,
    unsigned char *ciphertext,
    unsigned char *tag);

int ccm_encrypt_P256(unsigned char *plaintext, int plaintext_len,
    unsigned char *aad, int aad_len,
    unsigned char *key,
    unsigned char *iv,
    unsigned char *ciphertext,
    unsigned char *tag);

int ccm_decrypt_P256(unsigned char *ciphertext, int ciphertext_len,
    unsigned char *aad, int aad_len,
    unsigned char *tag,
    unsigned char *key,
    unsigned char *iv,
    unsigned char *plaintext);

int PRF_P256(unsigned char *plaintext, int plaintext_len,
    unsigned char *key,
    unsigned char *ciphertext,
    unsigned char *tag);
#endif