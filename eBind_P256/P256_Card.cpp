#include "P256_Card.h"
#include <cstdlib>
#include <ctime>

P256_Card::P256_Card(miracl *m, epoint *g, epoint *g1, epoint **h, 
    big *uid, big *K, big *CURVE_ORDER)
{
    this->mip = m;
    // this->g = g;
    this->g = epoint_init();
    epoint_copy(g, this->g);
    
    // this->g1 = g1;
    this->g1 = epoint_init();
    epoint_copy(g1, this->g1);

    this->h = h;

    // this->uid = uid;
    this->uid = mirvar(0);
    copy(*uid, this->uid);

    // this->K = K;
    this->K = mirvar(0);
    copy(*K, this->K);

    this->CURVE_ORDER = mirvar(0);
    copy(*CURVE_ORDER, this->CURVE_ORDER);
}

P256_Card::~P256_Card()
{
    epoint_free(g);
    epoint_free(g1);
    mirkill(uid);
    mirkill(K);
    mirkill(CURVE_ORDER);
}

/*
epoint *B, B must complete epoint_init() before call
join_card_pai_t *pai, pai must complete init before call
*/
int P256_Card::Join_RecvMsg1(u_char *n_I, int n_I_size, 
    u_char *n_c, int n_c_size,
    epoint *B, 
    join_card_pai_t *pai,
    double &time)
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
    printf("this->K:");
    PrintBig(this->K);
#endif
    uint8_t ciphertext[128] = {0};
    uint8_t tag[128] = {0};
    unsigned char key[32];
    // to_binary(this->K, 16, (char*)key);
    memset(key, 0x00, sizeof(key));
    big_to_bytes(32, this->K, (char*)key, FALSE);
#ifdef DEBUG_INFO
    printf("key is \n");
    BIO_dump_fp(stdout, (const char *)key, 32);
#endif
    PRF_P256(n_c, n_c_size, key, ciphertext, tag);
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
    // Big r;
    big r = mirvar(0);
    

    // Big p = pfc->order();

    // r = from_binary(16, (char*)ciphertext) % p;
    bytes_to_big(32, (char*)ciphertext, r);
    divide(r, CURVE_ORDER, CURVE_ORDER);
    

#ifdef DEBUG_INFO
    // cout<< "r:" << r << endl;
    printf("r:");
    PrintBig(r);
#endif
    // G1 h1_uid = pfc->mult(h[1], uid);
    epoint *h1_uid = epoint_init();
    ecurve_mult(uid, h[1], h1_uid);

    // G1 h0_r = pfc->mult(h[0], r);
    epoint *h0_r = epoint_init();
    ecurve_mult(r, h[0], h0_r);

    // (*B) = h1_uid + h0_r;
    // B complete init
    epoint_copy(h1_uid, B);
    ecurve_add(h0_r, B);

#ifdef DEBUG_INFO
    // cout<< "h1_uid:" << h1_uid.g << endl;
    // cout<< "h0_r:" << h0_r.g << endl;
    // cout<< "(*B):" << (*B).g << endl;
    printf("h1_uid:");
    PrintG1(h1_uid);
    printf("h0_r:");
    PrintG1(h0_r);
    printf("(*B):");
    PrintG1(B);
#endif
    // Big uid_tilde;
    // pfc->random(uid_tilde);
    big uid_tilde = RandBig(mip, &CURVE_ORDER);

    // Big r_tilde;
    // pfc->random(r_tilde);
    big r_tilde = RandBig(mip, &CURVE_ORDER);

    // Big Big_n_I = from_binary(n_I_size, (char*)n_I) % p;
    big Big_n_I = mirvar(0);
    bytes_to_big(n_I_size, (char*)n_I, Big_n_I);
    divide(Big_n_I, CURVE_ORDER, CURVE_ORDER);
#ifdef DEBUG_INFO
    // cout<< "Big_n_I:" << Big_n_I << endl;
    printf("Big_n_I:");
    PrintBig(Big_n_I);
#endif
    
    // pfc->start_hash();
    // pfc->add_to_hash(Big_n_I);
    // pfc->add_to_hash(*B);
    // pai->c = pfc->finish_hash_to_group();

    // pai must complete init
    unsigned char hashBuf[1024]; int L=0;
    memset(hashBuf, 0x00, sizeof(hashBuf));
    big X=mirvar(0);
    big Y=mirvar(0);
    L += big_to_bytes(32, Big_n_I, (char *)hashBuf+L, TRUE);
    epoint_get(B, X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    pai->c = HashToBig(mip, &CURVE_ORDER, hashBuf, L);
    
#ifdef DEBUG_INFO
    // cout<< "pai->c:" << pai->c << endl;
    printf("pai->c:");
    PrintBig(pai->c);
#endif
    // Big c_uid = ((pai->c) * uid) % p;
    // pai->uid_bar = (uid_tilde - c_uid) % p;
    big c_uid = mirvar(0);
    multiply(pai->c, uid, c_uid);
    divide(c_uid, CURVE_ORDER, CURVE_ORDER);
    subtract(uid_tilde, c_uid, pai->uid_bar);
    divide(pai->uid_bar, CURVE_ORDER, CURVE_ORDER);

    // Big c_r = ((pai->c) * r) % p;
    // pai->r_bar = (r_tilde - c_r) % p;
    big c_r = mirvar(0);
    multiply(pai->c, r, c_r);
    divide(c_r, CURVE_ORDER, CURVE_ORDER);
    subtract(r_tilde, c_r, pai->r_bar);
    divide(pai->r_bar, CURVE_ORDER, CURVE_ORDER);
    

    // G1 h1_uid_tilde = pfc->mult(h[1], uid_tilde);
    // G1 h0_r_tilde = pfc->mult(h[0], r_tilde);
    epoint *h1_uid_tilde = epoint_init();
    ecurve_mult(uid_tilde, h[1], h1_uid_tilde);
    epoint *h0_r_tilde = epoint_init();
    ecurve_mult(r_tilde, h[0], h0_r_tilde);
    
    // pai->Gamma_tilde = h1_uid_tilde + h0_r_tilde;
    epoint_copy((epoint*)h1_uid_tilde, pai->Gamma_tilde);
    ecurve_add(h0_r_tilde, pai->Gamma_tilde);
#ifdef DEBUG_INFO
    //test start
    cout<<"**************************" << endl;
    cout<<"********test start********" << endl;
    printf("pai->Gamma_tilde:");
    PrintG1(pai->Gamma_tilde);
    // epoint *h1_uid_tilde = epoint_init();
    // ecurve_mult(uid_tilde, h[1], h1_uid_tilde);
    big uid_bar_negate = mirvar(0);
    negify(pai->uid_bar, uid_bar_negate);
    epoint *h1_uid_uid_bar_negate = epoint_init();
    ecurve_mult(uid_bar_negate, h[1], h1_uid_uid_bar_negate);
    epoint *left = epoint_init();
    epoint_copy(h1_uid_tilde, left);
    ecurve_add(h1_uid_uid_bar_negate, left);
    
    // epoint *h1_uid = epoint_init();
    // ecurve_mult(uid, h[1], h1_uid);
    epoint *right = epoint_init();
    ecurve_mult(pai->c, h1_uid, right);

    printf("left = ");
    PrintG1(left);
    printf("right = ");
    PrintG1(right);
    if(epoint_comp(left, right)) {
        cout<<"left == right" << endl;
    } else {
        cout<<"left != right" << endl;
    }

    big r_bar_negate = mirvar(0);
    negify(pai->r_bar, r_bar_negate);
    epoint *h0_r_bar_negate = epoint_init();
    ecurve_mult(r_bar_negate, h[0], h0_r_bar_negate);
    epoint *left1 = epoint_init();
    epoint_copy(h0_r_tilde, left1);
    ecurve_add(h0_r_bar_negate, left1);
    
    epoint *right1 = epoint_init();
    ecurve_mult(pai->c, h0_r, right1);
    
    printf("left1 = ");
    PrintG1(left1);
    printf("right1 = ");
    PrintG1(right1);
    if(epoint_comp(left1, right1)) {
        cout<<"left1 == right1" << endl;
    } else {
        cout<<"left1 != right1" << endl;
    }

    printf("h[0]:");
    PrintG1(h[0]);
    printf("h[1]:");
    PrintG1(h[1]);
    cout<<"********test end**********" << endl;
    cout<<"**************************" << endl;
    //test end
#endif


    mirkill(r);
    mirkill(uid_tilde);
    mirkill(r_tilde);
    mirkill(Big_n_I);
    mirkill(c_uid);
    mirkill(c_r);

    epoint_free(h1_uid);
    epoint_free(h0_r);
    epoint_free(h1_uid_tilde);
    epoint_free(h0_r_tilde);

#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Card::Join_RecvMsg1 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Card::Join_RecvMsg1 Elapsed time: "<< time << " ms" << endl;
#endif
    return 0;
}

int P256_Card::Join_SendMsg2(u_char *n_c, int n_c_size,
    epoint *B, 
    join_card_pai_t *pai) 
{
    return 0;
}


int P256_Card::Presentation_RecvMsg2(u_char *n_h, int n_h_size,
    u_char *n_v, int n_v_size,
    u_char *n_c, int n_c_size,
    epoint *B, 
    join_card_pai_t *pai,
    double &time)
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
    unsigned char key[32];
    memset(key, 0x00, sizeof(key));
    // to_binary(this->K, 16, (char*)key);
    big_to_bytes(32, this->K, (char*)key, FALSE);
    PRF_P256(n, n_size, key, ciphertext, tag);
#ifdef DEBUG_INFO
    printf("Presentation_RecvMsg2 ciphertext is \n");
    for (int i = 0; i < 32; i++)
        printf("%02x", ciphertext[i]);
    printf("\n");
    printf("tag:");
    for (int i = 0; i < 16; i++)
        printf("%02x",  tag[i]);
    printf("\n");
#endif
    // Big r;
    // Big p = pfc->order();
    // r = from_binary(16, (char*)ciphertext) % p;
    big r = mirvar(0);
    big r_1 = mirvar(0);
    big r_2 = mirvar(0);
    bytes_to_big(32, (char*)ciphertext, r_1);
    bytes_to_big(32, (char*)ciphertext + 32, r_2);
    add(r_1, r_2, r);
    divide(r, CURVE_ORDER, CURVE_ORDER);
    mirkill(r_1);
    mirkill(r_2);

#ifdef DEBUG_INFO
    // cout<< "r:" << r << endl;
    printf("r:");
    PrintBig(r);
#endif
    // G1 h1_uid = pfc->mult(h[1], uid);
    epoint *h1_uid = epoint_init();
    ecurve_mult(uid, h[1], h1_uid);

    // G1 h0_r = pfc->mult(h[0], r);
    epoint *h0_r = epoint_init();
    ecurve_mult(r, h[0], h0_r);

    // (*B) = h1_uid + h0_r;
    epoint_copy(h1_uid, B);
    ecurve_add(h0_r, B);
#ifdef DEBUG_INFO
    // cout<< "h1_uid:" << h1_uid.g << endl;
    // cout<< "h0_r:" << h0_r.g << endl;
    // cout<< "(*B):" << (*B).g << endl;
    printf("h1_uid:");
    PrintG1(h1_uid);
    printf("h0_r:");
    PrintG1(h0_r);
    printf("(*B):");
    PrintG1(B);
#endif
    // Big uid_tilde;
    // pfc->random(uid_tilde);
    big uid_tilde = RandBig(mip, &CURVE_ORDER);

    // Big r_tilde;
    // pfc->random(r_tilde);
    big r_tilde = RandBig(mip, &CURVE_ORDER);

    // Big Big_n_v = from_binary(n_v_size, (char*)n_v) % p;
    big Big_n_v = mirvar(0);
    bytes_to_big(n_v_size, (char*)n_v, Big_n_v);
    divide(Big_n_v, CURVE_ORDER, CURVE_ORDER);
#ifdef DEBUG_INFO
    // cout<< "Big_n_v:" << Big_n_v << endl;
    printf("Big_n_v:");
    PrintBig(Big_n_v);
#endif
    // pfc->start_hash();
    // pfc->add_to_hash(Big_n_v);
    // pfc->add_to_hash(*B);
    // pai->c = pfc->finish_hash_to_group();
    unsigned char hashBuf[1024]; int L=0;
    memset(hashBuf, 0x00, sizeof(hashBuf));
    big X=mirvar(0);
    big Y=mirvar(0);
    L += big_to_bytes(32, Big_n_v, (char *)hashBuf+L, TRUE);
    epoint_get(B, X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    pai->c = HashToBig(mip, &CURVE_ORDER, hashBuf, L);
#ifdef DEBUG_INFO
    // cout<< "pai->c:" << pai->c << endl;
    printf("pai->c:");
    PrintBig(pai->c);
#endif
    // Big c_uid = ((pai->c) * uid) % p;
    // pai->uid_bar = (uid_tilde - c_uid) % p;
    big c_uid = mirvar(0);
    multiply(pai->c, uid, c_uid);
    divide(c_uid, CURVE_ORDER, CURVE_ORDER);
    subtract(uid_tilde, c_uid, pai->uid_bar);
    divide(pai->uid_bar, CURVE_ORDER, CURVE_ORDER);

    // Big c_r = ((pai->c) * r) % p;
    // pai->r_bar = (r_tilde - c_r) % p;
    big c_r = mirvar(0);
    multiply(pai->c, r, c_r);
    divide(c_r, CURVE_ORDER, CURVE_ORDER);
    subtract(r_tilde, c_r, pai->r_bar);
    divide(pai->r_bar, CURVE_ORDER, CURVE_ORDER);

    // G1 h1_uid_tilde = pfc->mult(h[1], uid_tilde);
    // G1 h0_r_tilde = pfc->mult(h[0], r_tilde);
    epoint *h1_uid_tilde = epoint_init();
    ecurve_mult(uid_tilde, h[1], h1_uid_tilde);
    epoint *h0_r_tilde = epoint_init();
    ecurve_mult(r_tilde, h[0], h0_r_tilde);

    // pai->Gamma_tilde = h1_uid_tilde + h0_r_tilde;
    epoint_copy((epoint*)h1_uid_tilde, pai->Gamma_tilde);
    ecurve_add(h0_r_tilde, pai->Gamma_tilde);

    mirkill(r);
    mirkill(uid_tilde);
    mirkill(r_tilde);
    mirkill(Big_n_v);
    mirkill(c_uid);
    mirkill(c_r);

    epoint_free(h1_uid);
    epoint_free(h0_r);
    epoint_free(h1_uid_tilde);
    epoint_free(h0_r_tilde);

#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Card::Presentation_RecvMsg2 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Card::Presentation_RecvMsg2 Elapsed time: "<< time << " ms" << endl;
    // cout<< "Card Presentation Time: "<< ms << " ms" << endl;
#endif
    return 0;
}

int P256_Card::Presentation_SendMsg3(
        u_char *n_c, int n_c_size,
        epoint *B, 
        join_card_pai_t *pai
    )
{
    return 0;
}