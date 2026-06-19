#include <openssl/aes.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

const int DEBUG = 0;

void handleErrors(const char *x)
{
    if (DEBUG)
    {
        fprintf(stderr, "%s error\n", x);
        ERR_print_errors_fp(stderr);
    }
    exit(1);
}

int ccm_encrypt(unsigned char *plaintext, int plaintext_len,
                unsigned char *aad, int aad_len,
                unsigned char *key,
                unsigned char *iv,
                unsigned char *ciphertext,
                unsigned char *tag)
{
    EVP_CIPHER_CTX *ctx;

    int len;

    int ciphertext_len;

    /* Create and initialise the context */
    if (!(ctx = EVP_CIPHER_CTX_new()))
        handleErrors("EVP_CIPHER_CTX_new()");

    /* Initialise the encryption operation. */
    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_128_ccm(), NULL, NULL, NULL))
        handleErrors("EVP_EncryptInit_ex()");

    /*
     * Setting IV len to 7. Not strictly necessary as this is the default
     * but shown here for the purposes of this example.
     */
    if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_SET_IVLEN, 7, NULL))
        handleErrors("EVP_EncryptInit_ex()");

    /* Set tag length */
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_SET_TAG, 16, NULL);

    /* Initialise key and IV */
    if (1 != EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv))
        handleErrors("EVP_EncryptInit_ex()");

    /* Provide the total plaintext length */
    if (1 != EVP_EncryptUpdate(ctx, NULL, &len, NULL, plaintext_len))
        handleErrors("EVP_EncryptUpdate()");

    /* Provide any AAD data. This can be called zero or one times as required */
    if (1 != EVP_EncryptUpdate(ctx, NULL, &len, aad, aad_len))
        handleErrors("EVP_EncryptUpdate()");

    /*
     * Provide the message to be encrypted, and obtain the encrypted output.
     * EVP_EncryptUpdate can only be called once for this.
     */
    if (1 != EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, plaintext_len))
        handleErrors("EVP_EncryptUpdate()");
    ciphertext_len = len;

    /*
     * Finalise the encryption. Normally ciphertext bytes may be written at
     * this stage, but this does not occur in CCM mode.
     */
    if (1 != EVP_EncryptFinal_ex(ctx, ciphertext + len, &len))
        handleErrors("EVP_EncryptFinal_ex()");
    ciphertext_len += len;

    /* Get the tag */
    if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_GET_TAG, 16, tag))
        handleErrors("EVP_CIPHER_CTX_ctrl()");

    /* Clean up */
    EVP_CIPHER_CTX_free(ctx);

    return ciphertext_len;
}
int ccm_decrypt(unsigned char *ciphertext, int ciphertext_len,
                unsigned char *aad, int aad_len,
                unsigned char *tag,
                unsigned char *key,
                unsigned char *iv,
                unsigned char *plaintext)
{
    EVP_CIPHER_CTX *ctx;
    int len;
    int plaintext_len;
    int ret;

    /* Create and initialise the context */
    if (!(ctx = EVP_CIPHER_CTX_new()))
        handleErrors("EVP_CIPHER_CTX_new()");

    /* Initialise the decryption operation. */
    if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_128_ccm(), NULL, NULL, NULL))
        handleErrors("EVP_DecryptInit_ex()");

    /* Setting IV len to 7. Not strictly necessary as this is the default
     * but shown here for the purposes of this example */
    if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_SET_IVLEN, 7, NULL))
        handleErrors("EVP_CIPHER_CTX_ctrl()");

    /* Set expected tag value. */
    if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_SET_TAG, 16, tag))
        handleErrors("EVP_CIPHER_CTX_ctrl()");

    /* Initialise key and IV */
    if (1 != EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv))
        handleErrors("EVP_DecryptInit_ex()");

    /* Provide the total ciphertext length */
    if (1 != EVP_DecryptUpdate(ctx, NULL, &len, NULL, ciphertext_len))
        handleErrors("EVP_DecryptUpdate()");

    /* Provide any AAD data. This can be called zero or more times as required */
    if (1 != EVP_DecryptUpdate(ctx, NULL, &len, aad, aad_len))
        handleErrors("EVP_DecryptUpdate()");

    /*
     * Provide the message to be decrypted, and obtain the plaintext output.
     * EVP_DecryptUpdate can be called multiple times if necessary
     */
    ret = EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len);

    plaintext_len = len;

    /* Clean up */
    EVP_CIPHER_CTX_free(ctx);

    if (ret > 0)
    {
        /* Success */
        return plaintext_len;
    }
    else
    {
        /* Verify failed */
        return -1;
    }
}

int PRF(unsigned char *plaintext, int plaintext_len,
    unsigned char *key,
    unsigned char *ciphertext,
    unsigned char *tag)
{
    uint8_t nonce[] = {0x11,0x11,0x11,0x11,0x11,0x11,0x11};
    uint8_t add[] = {0x00};
    ccm_encrypt(plaintext, plaintext_len, add, 0, key, nonce, ciphertext, tag);
#ifdef DEBUG_INFO
    printf("ciphertext:");
    for (int i = 0; i < 16; i++)
        printf("%02x", ciphertext[i]);
    printf("\n");
    printf("tag:");
    for (int i = 0; i < 16; i++)
        printf("%02x",  tag[i]);
    printf("\n");
#endif
    return 0;

}


int ccm_encrypt_P256(unsigned char *plaintext, int plaintext_len,
                unsigned char *aad, int aad_len,
                unsigned char *key,
                unsigned char *iv,
                unsigned char *ciphertext,
                unsigned char *tag)
{
    EVP_CIPHER_CTX *ctx;

    int len;

    int ciphertext_len;

    /* Create and initialise the context */
    if (!(ctx = EVP_CIPHER_CTX_new()))
        handleErrors("EVP_CIPHER_CTX_new()");

    /* Initialise the encryption operation. */
    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_ccm(), NULL, NULL, NULL))
        handleErrors("EVP_EncryptInit_ex()");

    /*
     * Setting IV len to 7. Not strictly necessary as this is the default
     * but shown here for the purposes of this example.
     */
    if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_SET_IVLEN, 7, NULL))
        handleErrors("EVP_EncryptInit_ex()");

    /* Set tag length */
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_SET_TAG, 16, NULL);

    /* Initialise key and IV */
    if (1 != EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv))
        handleErrors("EVP_EncryptInit_ex()");

    /* Provide the total plaintext length */
    if (1 != EVP_EncryptUpdate(ctx, NULL, &len, NULL, plaintext_len))
        handleErrors("EVP_EncryptUpdate()");

    /* Provide any AAD data. This can be called zero or one times as required */
    if (1 != EVP_EncryptUpdate(ctx, NULL, &len, aad, aad_len))
        handleErrors("EVP_EncryptUpdate()");

    /*
     * Provide the message to be encrypted, and obtain the encrypted output.
     * EVP_EncryptUpdate can only be called once for this.
     */
    if (1 != EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, plaintext_len))
        handleErrors("EVP_EncryptUpdate()");
    ciphertext_len = len;

    /*
     * Finalise the encryption. Normally ciphertext bytes may be written at
     * this stage, but this does not occur in CCM mode.
     */
    if (1 != EVP_EncryptFinal_ex(ctx, ciphertext + len, &len))
        handleErrors("EVP_EncryptFinal_ex()");
    ciphertext_len += len;

    /* Get the tag */
    if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_GET_TAG, 16, tag))
        handleErrors("EVP_CIPHER_CTX_ctrl()");

    /* Clean up */
    EVP_CIPHER_CTX_free(ctx);

    return ciphertext_len;
}
int ccm_decrypt_P256(unsigned char *ciphertext, int ciphertext_len,
                unsigned char *aad, int aad_len,
                unsigned char *tag,
                unsigned char *key,
                unsigned char *iv,
                unsigned char *plaintext)
{
    EVP_CIPHER_CTX *ctx;
    int len;
    int plaintext_len;
    int ret;

    /* Create and initialise the context */
    if (!(ctx = EVP_CIPHER_CTX_new()))
        handleErrors("EVP_CIPHER_CTX_new()");

    /* Initialise the decryption operation. */
    if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_256_ccm(), NULL, NULL, NULL))
        handleErrors("EVP_DecryptInit_ex()");

    /* Setting IV len to 7. Not strictly necessary as this is the default
     * but shown here for the purposes of this example */
    if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_SET_IVLEN, 7, NULL))
        handleErrors("EVP_CIPHER_CTX_ctrl()");

    /* Set expected tag value. */
    if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_SET_TAG, 16, tag))
        handleErrors("EVP_CIPHER_CTX_ctrl()");

    /* Initialise key and IV */
    if (1 != EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv))
        handleErrors("EVP_DecryptInit_ex()");

    /* Provide the total ciphertext length */
    if (1 != EVP_DecryptUpdate(ctx, NULL, &len, NULL, ciphertext_len))
        handleErrors("EVP_DecryptUpdate()");

    /* Provide any AAD data. This can be called zero or more times as required */
    if (1 != EVP_DecryptUpdate(ctx, NULL, &len, aad, aad_len))
        handleErrors("EVP_DecryptUpdate()");

    /*
     * Provide the message to be decrypted, and obtain the plaintext output.
     * EVP_DecryptUpdate can be called multiple times if necessary
     */
    ret = EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len);

    plaintext_len = len;

    /* Clean up */
    EVP_CIPHER_CTX_free(ctx);

    if (ret > 0)
    {
        /* Success */
        return plaintext_len;
    }
    else
    {
        /* Verify failed */
        return -1;
    }
}

int PRF_P256(unsigned char *plaintext, int plaintext_len,
    unsigned char *key,
    unsigned char *ciphertext,
    unsigned char *tag)
{
    uint8_t nonce[] = {0x11,0x11,0x11,0x11,0x11,0x11,0x11};
    uint8_t add[] = {0x00};
    ccm_encrypt_P256(plaintext, plaintext_len, add, 0, key, nonce, ciphertext, tag);
#ifdef DEBUG_INFO
    printf("ciphertext:");
    for (int i = 0; i < 16; i++)
        printf("%02x", ciphertext[i]);
    printf("\n");
    printf("tag:");
    for (int i = 0; i < 16; i++)
        printf("%02x",  tag[i]);
    printf("\n");
#endif
    return 0;

}

