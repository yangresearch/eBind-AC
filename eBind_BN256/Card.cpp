#include "Card.h"
#include <cstdlib>
#include <ctime>

Card::Card(PFC *p, G1 *g, G1 *g1, G1 *h, Big uid, Big K)
{
    this->pfc = p;
    this->g = g;
    this->g1 = g1;
    this->h = h;

    this->uid = uid;
    this->K = K;
}

Card::~Card()
{

}

int Card::Join_RecvMsg1(u_char *n_I, int n_I_size, 
    u_char *n_c, int n_c_size,
    G1 *B, 
    join_card_pai_t *pai, double &time)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
    // cout<<"Card::Join_RecvMsg1 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    if (RAND_bytes(n_c, n_c_size) != 1) {
        printf("Random generation failed!\n");
        return 1;
    }
#ifdef DEBUG_INFO
    printf("n_c is \n");
    BIO_dump_fp(stdout, (const char *)n_c, n_c_size);
#endif
    uint8_t ciphertext[128] = {0};
    uint8_t tag[128] = {0};
    unsigned char key[16];
    to_binary(this->K, 16, (char*)key);
    PRF(n_c, n_c_size, key, ciphertext, tag);
#ifdef DEBUG_INFO
    printf("RecvMsg1 ciphertext is \n");
    for (int i = 0; i < 16; i++)
        printf("%02x", ciphertext[i]);
    printf("\n");
    printf("tag:");
    for (int i = 0; i < 16; i++)
        printf("%02x",  tag[i]);
    printf("\n");
#endif
    Big r;
    Big p = pfc->order();
    r = from_binary(16, (char*)ciphertext) % p;
#ifdef DEBUG_INFO
    cout<< "r:" << r << endl;
#endif
    G1 h1_uid = pfc->mult(h[1], uid);
    G1 h0_r = pfc->mult(h[0], r);
    (*B) = h1_uid + h0_r;
#ifdef DEBUG_INFO
    cout<< "h1_uid:" << h1_uid.g << endl;
    cout<< "h0_r:" << h0_r.g << endl;
    cout<< "(*B):" << (*B).g << endl;
#endif
    Big uid_tilde;
    pfc->random(uid_tilde);
    Big r_tilde;
    pfc->random(r_tilde);

    Big Big_n_I = from_binary(n_I_size, (char*)n_I) % p;
#ifdef DEBUG_INFO
    cout<< "Big_n_I:" << Big_n_I << endl;
#endif
    pfc->start_hash();
    pfc->add_to_hash(Big_n_I);
    pfc->add_to_hash(*B);
    pai->c = pfc->finish_hash_to_group();
#ifdef DEBUG_INFO
    cout<< "pai->c:" << pai->c << endl;
#endif
    Big c_uid = ((pai->c) * uid) % p;
    pai->uid_bar = (uid_tilde - c_uid) % p;

    Big c_r = ((pai->c) * r) % p;
    pai->r_bar = (r_tilde - c_r) % p;

    G1 h1_uid_tilde = pfc->mult(h[1], uid_tilde);
    G1 h0_r_tilde = pfc->mult(h[0], r_tilde);

    pai->Gamma_tilde = h1_uid_tilde + h0_r_tilde;
#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Card::Join_RecvMsg1 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Card::Join_RecvMsg1 Elapsed time: "<< time << " micro second" << endl;
#endif
    return 0;
}

int Card::Join_SendMsg2(u_char *n_c, int n_c_size,
    G1 *B, 
    join_card_pai_t *pai) 
{
    return 0;
}

int Card::Presentation_RecvMsg2(u_char *n_h, int n_h_size,
    u_char *n_v, int n_v_size,
    u_char *n_c, int n_c_size,
    G1 *B, 
    join_card_pai_t *pai, double &time)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
    // cout<<"Card::Presentation_RecvMsg2 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    if (RAND_bytes(n_c, n_c_size) != 1) {
        printf("Random generation failed!\n");
        return 1;
    }
#ifdef DEBUG_INFO
    printf("n_c is \n");
    BIO_dump_fp(stdout, (const char *)n_c, n_c_size);
#endif
    int n_size = n_c_size + n_h_size;
    u_char n[n_size];
    memcpy(n, n_c, n_c_size);
    memcpy(n + n_c_size, n_h, n_h_size);
#ifdef DEBUG_INFO
    printf("n is \n");
    BIO_dump_fp(stdout, (const char *)n, n_size);
#endif
    uint8_t ciphertext[128] = {0};
    uint8_t tag[128] = {0};
    unsigned char key[16];
    to_binary(this->K, 16, (char*)key);
    PRF(n, n_size, key, ciphertext, tag);
#ifdef DEBUG_INFO
    printf("Presentation_RecvMsg2 ciphertext is \n");
    for (int i = 0; i < 16; i++)
        printf("%02x", ciphertext[i]);
    printf("\n");
    printf("tag:");
    for (int i = 0; i < 16; i++)
        printf("%02x",  tag[i]);
    printf("\n");
#endif
    Big r;
    Big p = pfc->order();
    // n is 32 bytes, so ciphertext is 32 bytes
    // r = from_binary(16, (char*)ciphertext) % p;
    
    Big r_1, r_2;
    r_1 = from_binary(16, (char*)ciphertext) % p;
    r_2 = from_binary(16, (char*)ciphertext + 16) % p;
    r = (r_1 + r_2) % p;

#ifdef DEBUG_INFO
    cout<< "r:" << r << endl;
#endif
    G1 h1_uid = pfc->mult(h[1], uid);
    G1 h0_r = pfc->mult(h[0], r);
    (*B) = h1_uid + h0_r;
#ifdef DEBUG_INFO
    cout<< "h1_uid:" << h1_uid.g << endl;
    cout<< "h0_r:" << h0_r.g << endl;
    cout<< "(*B):" << (*B).g << endl;
#endif
    Big uid_tilde;
    pfc->random(uid_tilde);
    Big r_tilde;
    pfc->random(r_tilde);

    Big Big_n_v = from_binary(n_v_size, (char*)n_v) % p;
#ifdef DEBUG_INFO
    cout<< "Big_n_v:" << Big_n_v << endl;
#endif
    pfc->start_hash();
    pfc->add_to_hash(Big_n_v);
    pfc->add_to_hash(*B);
    pai->c = pfc->finish_hash_to_group();
#ifdef DEBUG_INFO
    cout<< "pai->c:" << pai->c << endl;
#endif
    Big c_uid = ((pai->c) * uid) % p;
    pai->uid_bar = (uid_tilde - c_uid) % p;

    Big c_r = ((pai->c) * r) % p;
    pai->r_bar = (r_tilde - c_r) % p;

    G1 h1_uid_tilde = pfc->mult(h[1], uid_tilde);
    G1 h0_r_tilde = pfc->mult(h[0], r_tilde);

    pai->Gamma_tilde = h1_uid_tilde + h0_r_tilde;
#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Card::Presentation_RecvMsg2 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Card::Presentation_RecvMsg2 Elapsed time: "<< time << " micro second" << endl;
#endif
    return 0;
}

int Card::Presentation_SendMsg3(
        u_char *n_c, int n_c_size,
        G1 *B, 
        join_card_pai_t *pai
    )
{
    return 0;
}