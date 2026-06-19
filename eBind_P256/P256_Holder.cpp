#include "P256_Holder.h"
#include <cstdlib>
#include <ctime>

P256_Holder::P256_Holder(miracl *m, epoint *g, epoint *g1, epoint **h, 
        big *uid, big *K, epoint *Q, big *CURVE_ORDER)
{
    // this->pfc = p;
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

    // this->Q = Q;
    this->Q = epoint_init();
    epoint_copy(Q, this->Q);

    this->CURVE_ORDER = mirvar(0);
    copy(*CURVE_ORDER, this->CURVE_ORDER);

    this->s_prime = mirvar(0);
    this->r = mirvar(0);
}

P256_Holder::~P256_Holder()
{
    epoint_free(g);
    epoint_free(g1);
    mirkill(uid);
    mirkill(K);
    epoint_free(Q);
    mirkill(CURVE_ORDER);
    mirkill(s_prime);
    mirkill(r);
}

int P256_Holder::UKeyGen()
{    
    // pfc->random(usk.z);
    // upk.Z = pfc->mult(*g, usk.z);
    usk.z = RandBig(mip, &CURVE_ORDER);
    ecurve_mult(usk.z, g, upk.Z);

#ifdef DEBUG_INFO
    // cout << "usk.z:" << usk.z << endl;
    // cout << "upk.Z:" << upk.Z.g << endl;
    printf("usk.z:");
    PrintBig(usk.z);
    printf("upk.Z:");
    PrintG1(upk.Z);
#endif
    return 0;
}

int P256_Holder::getUpk(upk_t *upk)
{
    // upk->Z = this->upk.Z;
    epoint_copy(this->upk.Z, upk->Z);
    return 0;
}

int P256_Holder::Join_RecvMsg3(u_char *n_I, int n_I_size, 
    u_char *n_c, int n_c_size,
    join_card_pai_t *pai,
    ipk_t *ipk,
    big *m, int m_size,
    int *H, int H_size,
    epoint *C,
    join_hold_pai_prime_t *pai_prime,
    double &time)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
    // cout<<"Holder::Join_RecvMsg3 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    // Big p = pfc->order();
    // pfc->random(s_prime);
    s_prime = RandBig(mip, &CURVE_ORDER);

    // G1 h0_s_prime = pfc->mult(h[0], s_prime);
    epoint *h0_s_prime = epoint_init();
    ecurve_mult(s_prime, h[0], h0_s_prime);

    // G1 w_usk = pfc->mult(ipk->w, usk.z);
    epoint *w_usk = epoint_init();
    ecurve_mult(usk.z, ipk->w, w_usk);


    // Big BIG_ZERO = 0;
    // G1 G1_ZERO = pfc->mult(*g, BIG_ZERO);
    // G1 h_m_pai = G1_ZERO;
//     for(int i=0;i<H_size;i++) {
//         // G1 h_m = pfc->mult(h[I_attributes + 2 + i], m[H[i]]);
// #ifdef DEBUG_INFO
//         cout<< "i is:" << i << " H[i] is :"<< H[i] << " h[H[i] + 1] is :" << h[H[i] + 1].g << " m[H[i]] is: " << m[H[i]]<< endl;
// #endif
//         G1 h_m = pfc->mult(h[H[i] + 1], m[H[i]]);
//         h_m_pai = h_m_pai + h_m;
//     }
    epoint *h_m_pai = epoint_init();
    epoint *h_m = epoint_init();
    for(int i=0;i<H_size;i++) {
#ifdef DEBUG_INFO
        cout<< "P256_Holder::Join_RecvMsg3, i is:" << i << " H[i] is :"<< H[i] << " h[H[i] + 1] is :" ;
        PrintG1(h[H[i] + 1]);
        cout << " m[H[i]] is: ";
        PrintBig(m[H[i]]);
#endif
        ecurve_mult(m[H[i]], h[H[i] + 1], h_m);
        ecurve_add(h_m, h_m_pai);
    }
    epoint_free(h_m);

    // (*C) = h0_s_prime + w_usk;
    epoint_copy(h0_s_prime, C);
    ecurve_add(w_usk, C);

#ifdef DEBUG_INFO
    // cout << "h0_s_prime + w_usk is " << C->g << endl;
    // cout << "h_m_pai " << h_m_pai.g << endl;
    printf("h0_s_prime + w_usk is ");
    PrintG1(C);
    printf("h_m_pai is ");
    PrintG1(h_m_pai);
#endif
    // (*C) = (*C) + h_m_pai;
    ecurve_add(h_m_pai, C);
#ifdef DEBUG_INFO
    // cout << "C is " << C->g << endl;
    printf("C is ");
    PrintG1(C);
#endif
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
    printf("RecvMsg3 ciphertext is \n");
    for (int i = 0; i < 16; i++)
        printf("%02x", ciphertext[i]);
    printf("\n");
    printf("tag:");
    for (int i = 0; i < 16; i++)
        printf("%02x",  tag[i]);
    printf("\n");
#endif
    // r = from_binary(16, (char*)ciphertext) % p;
    bytes_to_big(32, (char*)ciphertext, r);
    divide(r, CURVE_ORDER, CURVE_ORDER);
#ifdef DEBUG_INFO
    // cout<< "r:" << r << endl;
    printf("r:");
    PrintBig(r);
#endif
    // G1 h0_r = pfc->mult(h[0], r);
    // G1 B = h0_r + (*Q);
    epoint *h0_r = epoint_init();
    ecurve_mult(r, h[0], h0_r);
    epoint *B = epoint_init();
    epoint_copy(h0_r, B);
    ecurve_add(Q, B);
#ifdef DEBUG_INFO
    printf("h[0]:");
    PrintG1(h[0]);
    printf("B:");
    PrintG1(B);
    printf("Q:");
    PrintG1(Q);
#endif

    /*
    start pai_prime
    */

    // Big usk_tilde;
    // Big r_tilde;
    // Big s_tilde_prime;
    // Big m_tilde[H_size];
    // pfc->random(usk_tilde);
    // pfc->random(r_tilde);
    // pfc->random(s_tilde_prime);
    // for(int i=0;i<H_size;i++) 
    // {
    //     pfc->random(m_tilde[i]);
    // }
    big usk_tilde = mirvar(0);
    big r_tilde = mirvar(0);
    big s_tilde_prime = mirvar(0);
    big m_tilde[H_size];
    usk_tilde = RandBig(mip, &CURVE_ORDER);
    r_tilde = RandBig(mip, &CURVE_ORDER);
    s_tilde_prime = RandBig(mip, &CURVE_ORDER);
    for(int i=0;i<H_size;i++) 
    {
        m_tilde[i] = mirvar(0);
        m_tilde[i] = RandBig(mip, &CURVE_ORDER);
    }


    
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
    // pfc->add_to_hash(upk.Z);
    // pfc->add_to_hash(*C);
    // for(int i=0;i<H_size;i++) {
    //     Big big_tmp = H[i];
    //     pfc->add_to_hash(big_tmp);
    // }
    // pai_prime->c = pfc->finish_hash_to_group();

    unsigned char hashBuf[1024]; int L=0;
    memset(hashBuf, 0x00, sizeof(hashBuf));
    big X=mirvar(0);
    big Y=mirvar(0);
    L += big_to_bytes(32, Big_n_I, (char *)hashBuf+L, TRUE);
    epoint_get(upk.Z, X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    epoint_get(C, X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    big big_tmp = mirvar(0);
    for(int i=0;i<H_size;i++) {
        convert(H[i], big_tmp);
#ifdef DEBUG_INFO
        printf("H[i] = %d, big is ", H[i]);
        PrintBig(big_tmp);
#endif
        L += big_to_bytes(32, big_tmp, (char *)hashBuf+L, TRUE);
    }
#ifdef DEBUG_INFO
    printf("RecvMsg3 hashBuf is [%d]\n", L);
    BIO_dump_fp(stdout, (const char *)hashBuf, L);
#endif
    pai_prime->c = HashToBig(mip, &CURVE_ORDER, hashBuf, L);

    // G1 C_c = pfc->mult(*C, pai_prime->c);
    epoint *C_c = epoint_init();
    ecurve_mult(pai_prime->c, C, C_c);
#ifdef DEBUG_INFO
    // cout << "pai_prime->c:" << pai_prime->c << endl;
    // cout << "C_c:" << C_c.g << endl;
    printf("pai_prime->c is:");
    PrintBig(pai_prime->c);
    printf("C_c is:");
    PrintG1(C_c);
#endif
    // Big c_usk = (pai_prime->c * usk.z ) % p;
    // pai_prime->usk_bar = (usk_tilde - c_usk) % p;
    big c_usk = mirvar(0);
    multiply(pai_prime->c, usk.z, c_usk);
    divide(c_usk, CURVE_ORDER, CURVE_ORDER);
    subtract(usk_tilde, c_usk, pai_prime->usk_bar);
    divide(pai_prime->usk_bar, CURVE_ORDER, CURVE_ORDER);
    
    // Big c_r = (pai_prime->c * r) % p;
    // pai_prime->r_bar = (r_tilde - c_r) % p;
    big c_r = mirvar(0);
    multiply(pai_prime->c, r, c_r);
    divide(c_r, CURVE_ORDER, CURVE_ORDER);
    subtract(r_tilde, c_r, pai_prime->r_bar);
    divide(pai_prime->r_bar, CURVE_ORDER, CURVE_ORDER);

    // Big c_s_prime = (pai_prime->c * s_prime) % p;
    // pai_prime->s_bar_prime = (s_tilde_prime - c_s_prime) % p;
    big c_s_prime = mirvar(0);
    multiply(pai_prime->c, s_prime, c_s_prime);
    divide(c_s_prime, CURVE_ORDER, CURVE_ORDER);
    subtract(s_tilde_prime, c_s_prime, pai_prime->s_bar_prime);
    divide(pai_prime->s_bar_prime, CURVE_ORDER, CURVE_ORDER);

    // for(int i=0;i<H_size;i++) 
    // {
    //     Big c_m = ( pai_prime->c * m[H[i]]) % p;
    //     pai_prime->m_bar[i] = (m_tilde[i] - c_m) % p;
    // }
    // pai_prime->upk_tilde = pfc->mult(*g, usk_tilde);
    big c_m = mirvar(0);
    for(int i=0;i<H_size;i++) 
    {
        multiply(pai_prime->c, m[H[i]], c_m);
        divide(c_m, CURVE_ORDER, CURVE_ORDER);
        subtract(m_tilde[i], c_m, pai_prime->m_bar[i]);
        divide(pai_prime->m_bar[i], CURVE_ORDER, CURVE_ORDER);
    }
    mirkill(c_m);
    ecurve_mult(usk_tilde, g, pai_prime->upk_tilde);

    // pai_prime->Gamma_tilde_1 = pfc->mult(h[0], r_tilde);
    ecurve_mult(r_tilde, h[0], pai_prime->Gamma_tilde_1);
#ifdef DEBUG_INFO
    printf("pai_prime->Gamma_tilde_1 is:");
    PrintG1(pai_prime->Gamma_tilde_1);
#endif

    // G1 h0_s_tilde_prime = pfc->mult(h[0], s_tilde_prime);
    // G1 w_usk_tilde = pfc->mult(ipk->w, usk_tilde);
    epoint *h0_s_tilde_prime = epoint_init();
    ecurve_mult(s_tilde_prime, h[0], h0_s_tilde_prime);
    epoint *w_usk_tilde = epoint_init();
    ecurve_mult(usk_tilde, ipk->w, w_usk_tilde);


    // G1 h_m_tiler_pai = G1_ZERO;
    // for(int i=0;i<H_size;i++) {
    //     G1 h_m_tilde = pfc->mult(h[H[i] + 1], m_tilde[i]);
    //     h_m_tiler_pai = h_m_tiler_pai + h_m_tilde;
    // }
    epoint *h_m_tiler_pai = epoint_init();
    epoint *h_m_tilde = epoint_init();
    for(int i=0;i<H_size;i++) {
        ecurve_mult(m_tilde[i], h[H[i] + 1], h_m_tilde);
        ecurve_add(h_m_tilde, h_m_tiler_pai);
    }
    epoint_free(h_m_tilde);

    // pai_prime->Gamma_tilde_2 =  h0_s_tilde_prime + w_usk_tilde;
    // pai_prime->Gamma_tilde_2 = pai_prime->Gamma_tilde_2 + h_m_tiler_pai;
    epoint_copy(h0_s_tilde_prime, pai_prime->Gamma_tilde_2);
    ecurve_add(w_usk_tilde, pai_prime->Gamma_tilde_2);
    ecurve_add(h_m_tiler_pai, pai_prime->Gamma_tilde_2);

#ifdef DEBUG_INFO
    // cout << "pai_prime->Gamma_tilde_2 is:" << pai_prime->Gamma_tilde_2.g << endl;
    printf("pai_prime->Gamma_tilde_2 is:");
    PrintG1(pai_prime->Gamma_tilde_2);
#endif

#ifdef DEBUG_INFO
    cout<<"**************************" << endl;
    cout<<"********debug start*******" << endl;

    epoint *B_Q = epoint_init();
    epoint *Q_MINUS_ONE = epoint_init();
    
    big ONE = mirvar(1);
    big MINUS_ONE = mirvar(-1);
    // negify(ONE, MINUS_ONE);
    printf("ONE is:");
    PrintBig(ONE);
    printf("MINUX_ONE is:");
    PrintBig(MINUS_ONE);
    printf("Q is:");
    PrintG1(Q);
    ecurve_mult(MINUS_ONE, Q, Q_MINUS_ONE);
    printf("Q_MINUS_ONE is:");
    PrintG1(Q_MINUS_ONE);
    printf("B is:");
    PrintG1(B);
    epoint *B_Q_MINUS_ONE = epoint_init();
    epoint_copy(B, B_Q_MINUS_ONE);
    ecurve_add(Q_MINUS_ONE, B_Q_MINUS_ONE);
    printf("B_Q_MINUS_ONE is:");
    PrintG1(B_Q_MINUS_ONE);
    printf("h0_r is:");
    PrintG1(h0_r);
    printf("pai_prime->c is:");
    PrintBig(pai_prime->c);
    if(epoint_comp(B_Q_MINUS_ONE, h0_r)) {
        printf("B_Q_MINUS_ONE == h0_r\n");
    } else {
        printf("B_Q_MINUS_ONE != h0_r\n");
    }

    
    big r_bar_negate = mirvar(0);
    negify(pai_prime->r_bar, r_bar_negate);
    epoint *h0_r_bar_negate = epoint_init();
    ecurve_mult(r_bar_negate, h[0], h0_r_bar_negate);
    epoint *Gamma_tilde_1_h0_r_bar_negate = epoint_init();
    epoint_copy(pai_prime->Gamma_tilde_1, Gamma_tilde_1_h0_r_bar_negate);
    ecurve_add(h0_r_bar_negate, Gamma_tilde_1_h0_r_bar_negate);
    epoint *h0_r_c = epoint_init();
    ecurve_mult(pai_prime->c, h0_r, h0_r_c);
    printf("Gamma_tilde_1_h0_r_bar_negate is:");
    PrintG1(Gamma_tilde_1_h0_r_bar_negate);
    printf("h0_r_c is:");
    PrintG1(h0_r_c);
    if(epoint_comp(Gamma_tilde_1_h0_r_bar_negate, h0_r_c)) {
        printf("Gamma_tilde_1_h0_r_bar_negate == h0_r_c\n");
    } else {
        printf("Gamma_tilde_1_h0_r_bar_negate != h0_r_c\n");
    }

    cout<<"********debug end**** ****" << endl;
    cout<<"********************* ****" << endl;
#endif

    epoint_free(h0_s_prime);
    epoint_free(w_usk);
    epoint_free(h_m_pai);
    epoint_free(h0_r);
    epoint_free(B);
    epoint_free(C_c);
    epoint_free(h0_s_tilde_prime);
    epoint_free(w_usk_tilde);
    epoint_free(h_m_tiler_pai);

    mirkill(usk_tilde);
    mirkill(r_tilde);
    mirkill(s_tilde_prime);
    for(int i=0;i<H_size;i++) 
    {
        mirkill(m_tilde[i]);
    }
    mirkill(Big_n_I);
    mirkill(X);
    mirkill(Y);
    mirkill(big_tmp);
    mirkill(c_usk);
    mirkill(c_r);
    mirkill(c_s_prime);

#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Holder::Join_RecvMsg3 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Holder::Join_RecvMsg3 Elapsed time: "<< time << " ms" << endl;
#endif

    return 0;
}

int P256_Holder::Join_SendMsg4(upk_t *upk, epoint *C,
    int *H, int H_size, 
    join_hold_pai_prime_t *pai_prime)
{
    return 0;
}

int P256_Holder::Join_RecvMsg5(int *H, int H_size, 
    int *I, int I_size,
    epoint *Q,
    ipk_t *ipk,
    big *m, int m_size,
    big *e,
    big *s,
    epoint *A,
    join_hold_pai_tilde_t *pai_tilde,
    epoint *phi, epoint *C,
    double &time)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
    // cout<<"Holder::Join_RecvMsg5 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    // Big p = pfc->order();
    // Big s_s_prime = ((*s) + s_prime) % p;
    // Big s_bar = (s_s_prime + r) % p;
    // G1 h0_s_bar = pfc->mult(h[0], s_bar);
    // G1 w_usk = pfc->mult(ipk->w, usk.z);
    big s_s_prime = mirvar(0);
    add(*s, s_prime, s_s_prime);
    divide(s_s_prime, CURVE_ORDER, CURVE_ORDER);
    big s_bar = mirvar(0);
    add(s_s_prime, r, s_bar);
    divide(s_bar, CURVE_ORDER, CURVE_ORDER);
    epoint *h0_s_bar = epoint_init();
    ecurve_mult(s_bar, h[0], h0_s_bar);
    epoint *w_usk = epoint_init();
    ecurve_mult(usk.z, ipk->w, w_usk);


    // Big BIG_ZERO = 0;
    // G1 G1_ZERO = pfc->mult(*g, BIG_ZERO);
    // G1 h_m_pai = G1_ZERO;
    // for(int i=0;i<H_size;i++) {
    //     // cout<< "i is:" << i << " H[i] is :"<< H[i] << " h[H[i] + 1] is :" << h[H[i] + 1].g << " m[H[i]] is: " << m[H[i]]<< endl;
    //     G1 h_m = pfc->mult(h[H[i] + 1], m[H[i]]);
    //     h_m_pai = h_m_pai + h_m;
    // }
    // for(int i=0;i<I_size;i++) {
    //     // cout<< "i is:" << i << " I[i] is :"<< I[i] << " h[I[i] + 1] is :" << h[I[i] + 1].g << " m[I[i]] is: " << m[I[i]]<< endl;
    //     G1 h_m = pfc->mult(h[I[i] + 1], m[I[i]]);
    //     h_m_pai = h_m_pai + h_m;
    // }
    epoint *h_m_pai = epoint_init(); 
    epoint *h_m = epoint_init(); 
    for(int i=0;i<H_size;i++) {
        ecurve_mult(m[H[i]], h[H[i] + 1], h_m);
        ecurve_add(h_m, h_m_pai);
    }
    for(int i=0;i<I_size;i++) {
        ecurve_mult(m[I[i]], h[I[i] + 1], h_m);
        ecurve_add(h_m, h_m_pai);
    }
    epoint_free(h_m);

    // G1 g1_h0_s_bar = (*g1) + h0_s_bar;
    // G1 Q_w_usk = (*Q) + w_usk;
    // G1 g1_h0_s_bar_Q_w_usk = g1_h0_s_bar + Q_w_usk;
    // G1 C_L = g1_h0_s_bar_Q_w_usk + h_m_pai;
    epoint *C_L = epoint_init(); 
    epoint_copy(g1, C_L);
    ecurve_add(h0_s_bar, C_L);
    ecurve_add(Q, C_L);
    ecurve_add(w_usk, C_L);
    ecurve_add(h_m_pai, C_L);

#ifdef DEBUG_INFO
    // cout<< "RecvMsg5 C_L is:" << C_L.g << endl;
    printf("RecvMsg5 C_L is");
    PrintG1(C_L);
#endif
    // Big e_negate = (*e);
    // e_negate.negate();
    // G1 A_e_negate = pfc->mult(*A, e_negate);
    // (*phi) = C_L + A_e_negate;
    big e_negate = mirvar(0);
    negify(*e, e_negate);
    ecurve_mult(e_negate, A, phi);
    ecurve_add(C_L, phi);
#ifdef DEBUG_INFO
    // cout<< "RecvMsg5 phi is:" << phi->g << endl;
    printf("RecvMsg5 phi is");
    PrintG1(phi);
#endif
    // pfc->start_hash();
    // pfc->add_to_hash(*A);
    // pfc->add_to_hash(*e);
    // pfc->add_to_hash(*s);
    // pfc->add_to_hash(*phi);
    // Big c = pfc->finish_hash_to_group();
    unsigned char hashBuf[1024]; int L=0;
    memset(hashBuf, 0x00, sizeof(hashBuf));
    big X=mirvar(0);
    big Y=mirvar(0);
    epoint_get(A, X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, *e, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, *s, (char *)hashBuf+L, TRUE);
    epoint_get(phi, X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    big c = mirvar(0);
    c = HashToBig(mip, &CURVE_ORDER, hashBuf, L);

#ifdef DEBUG_INFO
    // cout << "c=" << c << endl;
    // cout<< "pai_tilde->c is:" << pai_tilde->c << endl;
    printf("c=");
    PrintBig(c);
    printf("pai_tilde->c is:");
    PrintBig(pai_tilde->c);
#endif
    if(mr_compare(c, pai_tilde->c) == 0) {
#ifdef DEBUG_INFO
        printf("join recv msg5 c == pai_tilde->c\n");
#endif
    } else {
        printf("join recv msg5 c != pai_tilde->c\n");
        return 3;
    }

    // G1 A_isk_bar = pfc->mult((*A), pai_tilde->isk_bar);
    // G1 phi_c = pfc->mult(*phi, c);
    // G1 phi_tilde = A_isk_bar + phi_c;
    epoint *A_isk_bar = epoint_init();
    ecurve_mult(pai_tilde->isk_bar, A, A_isk_bar);
    epoint *phi_c = epoint_init();
    ecurve_mult(c, phi, phi_c);
    epoint *phi_tilde = epoint_init();
    epoint_copy(A_isk_bar, phi_tilde);
    ecurve_add(phi_c, phi_tilde);
#ifdef DEBUG_INFO
    // cout<< "pai_tilde->phi_tilde is:" << pai_tilde->phi_tilde.g << endl;
    // cout<< "phi_tilde is:" << phi_tilde.g << endl;
    printf("pai_tilde->phi_tilde is:");
    PrintG1(pai_tilde->phi_tilde);
    printf("phi_tilde is:");
    PrintG1(phi_tilde);
    
#endif
    if(epoint_comp(phi_tilde, pai_tilde->phi_tilde)) {
#ifdef DEBUG_INFO
        printf("join recv msg5 phi_tilde == pai_tilde->phi_tilden\n");
#endif
    } else {
        printf("join recv msg5 phi_tilde != pai_tilde->phi_tilde\n");
        return 3;
    }

    // G1 g_isk_bar = pfc->mult(*g, pai_tilde->isk_bar);
    // G1 ipk_c = pfc->mult(ipk->w, c);
    // G1 ipk_tilde = g_isk_bar + ipk_c;
    epoint *g_isk_bar = epoint_init();
    ecurve_mult(pai_tilde->isk_bar, g, g_isk_bar);
    epoint *ipk_c = epoint_init();
    ecurve_mult(c, ipk->w, ipk_c);
    epoint *ipk_tilde = epoint_init();
    epoint_copy(g_isk_bar, ipk_tilde);
    ecurve_add(ipk_c, ipk_tilde);
    
#ifdef DEBUG_INFO
    // cout<< "pai_tilde->ipk_tilde is:" << pai_tilde->ipk_tilde.g << endl;
    // cout<< "ipk_tilde is:" << ipk_tilde.g << endl;
    printf("pai_tilde->ipk_tilde is:");
    PrintG1(pai_tilde->ipk_tilde);
    printf("ipk_tilde is:");
    PrintG1(ipk_tilde);
#endif
    if(epoint_comp(ipk_tilde, pai_tilde->ipk_tilde)) {
#ifdef DEBUG_INFO
        printf("join recv msg5 ipk_tilde == pai_tilde->ipk_tilde\n");
#endif
    } else {
        printf("join recv msg5 ipk_tilde != pai_tilde->ipk_tilde\n");
        return 3;
    }

    // List_H.C = (*C);
    // List_H.Q = (*Q);
    // List_H.K = K;
    // List_H.C_L = C_L;
    // List_H.phi = (*phi);
    // List_H.segma.A = (*A);
    // List_H.segma.e = (*e);
    // List_H.segma.s_bar = s_bar;
    epoint_copy(C, List_H.C);
    epoint_copy(Q, List_H.Q);
    copy(K, List_H.K);
    epoint_copy(C_L, List_H.C_L);
    epoint_copy(phi, List_H.phi);
    epoint_copy(A, List_H.segma.A);
    copy(*e, List_H.segma.e);
    copy(s_bar, List_H.segma.s_bar);

    mirkill(s_s_prime);
    mirkill(s_bar);
    mirkill(e_negate);
    mirkill(X);
    mirkill(Y);
    mirkill(c);
    epoint_free(h0_s_bar);
    epoint_free(w_usk);
    epoint_free(h_m_pai);
    epoint_free(C_L);
    epoint_free(A_isk_bar);
    epoint_free(phi_c);
    epoint_free(phi_tilde);
    epoint_free(g_isk_bar);
    epoint_free(ipk_c);
    epoint_free(ipk_tilde);

#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Holder::Join_RecvMsg5 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Holder::Join_RecvMsg5 Elapsed time: "<< time << " ms" << endl;
#endif
    return 0;
}

int P256_Holder::BBZKP_step1(epoint *A, epoint *phi, 
    big *eta,
    epoint **A_prime, 
    epoint **A_bar,
    double &time
)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
    // cout<<"Holder::BBZKP_step1 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    // for(int i=0;i<n_credential_show_times;i++) {
    //     pfc->random(eta[i]);
    // }
    for(int i=0;i<n_credential_show_times;i++) {
        eta[i] = RandBig(mip, &CURVE_ORDER);
    }
    
    // for(int i=0;i<n_credential_show_times;i++) {
    //     A_prime[i] = pfc->mult(*A, eta[i]);
    //     A_bar[i] = pfc->mult(*phi, eta[i]);
    // }
    for(int i=0;i<n_credential_show_times;i++) {
        ecurve_mult(eta[i], A, A_prime[i]);
        ecurve_mult(eta[i], phi, A_bar[i]);
    }
#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Holder::BBZKP_step1 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Holder::BBZKP_step1 Elapsed time: "<< time << " ms" << endl;
#endif
    return 0;
}

int P256_Holder::BBZKP_step3(
        big *alpha,
        big *beta,
        big *eta,
        epoint **A_prime, 
        epoint **A_bar,
        epoint **Psi,
        big *e_prime,
        big *e_hat,
        double &time)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
    // cout<<"Holder::BBZKP_step3 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    // for(int i=0;i<n_credential_show_times;i++) {
    //     pfc->random(alpha[i]);
    //     pfc->random(beta[i]);
    // }
    for(int i=0;i<n_credential_show_times;i++) {
        alpha[i] = RandBig(mip, &CURVE_ORDER);
        beta[i] = RandBig(mip, &CURVE_ORDER);
    }

    // G1 Psi_tilde[n_credential_show_times];
    // for(int i=0;i<n_credential_show_times;i++) {
    //     G1 Psi_eta = pfc->mult(Psi[i], eta[i]);

    //     Big alpha_negate = alpha[i];
    //     alpha_negate.negate();
    //     G1 A_prime_alpha_negate = pfc->mult(A_prime[i], alpha_negate);

    //     Big beta_negate = beta[i];
    //     beta_negate.negate();
    //     G1 A_bar_beta_negate = pfc->mult(A_bar[i], beta_negate);

    //     G1 tmp = Psi_eta + A_prime_alpha_negate;
    //     Psi_tilde[i] = tmp + A_bar_beta_negate;
    // }
    epoint *Psi_tilde[n_credential_show_times];
    epoint *Psi_eta = epoint_init();
    big alpha_negate = mirvar(0);
    epoint *A_prime_alpha_negate = epoint_init();
    big beta_negate = mirvar(0);
    epoint *A_bar_beta_negate = epoint_init();
    for(int i=0;i<n_credential_show_times;i++) {
        Psi_tilde[i] = epoint_init();
        ecurve_mult(eta[i], Psi[i], Psi_eta);
        negify(alpha[i], alpha_negate);
        ecurve_mult(alpha_negate, A_prime[i], A_prime_alpha_negate);
        negify(beta[i], beta_negate);
        ecurve_mult(beta_negate, A_bar[i], A_bar_beta_negate);
        epoint_copy(Psi_eta, Psi_tilde[i]);
        ecurve_add(A_prime_alpha_negate, Psi_tilde[i]);
        ecurve_add(A_bar_beta_negate, Psi_tilde[i]);
    }
    epoint_free(Psi_eta);
    mirkill(alpha_negate);
    epoint_free(A_prime_alpha_negate);
    mirkill(beta_negate);
    epoint_free(A_bar_beta_negate);


    // Big p = pfc->order();
    // for(int i=0;i<n_credential_show_times;i++) {
    //     pfc->start_hash();
    //     pfc->add_to_hash(A_prime[i]);
    //     pfc->add_to_hash(A_bar[i]);
    //     pfc->add_to_hash(Psi_tilde[i]);
    //     e_prime[i] = pfc->finish_hash_to_group();

    //     e_hat[i] = (e_prime[i] + beta[i]) % p;
    // }
    unsigned char hashBuf[1024]; int L=0;
    memset(hashBuf, 0x00, sizeof(hashBuf));
    big X=mirvar(0);
    big Y=mirvar(0);
    for(int i=0;i<n_credential_show_times;i++) {
        L = 0;
        epoint_get(A_prime[i], X, Y);
        L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
        L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
        epoint_get(A_bar[i], X, Y);
        L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
        L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
        epoint_get(Psi_tilde[i], X, Y);
        L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
        L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
        e_prime[i] = HashToBig(mip, &CURVE_ORDER, hashBuf, L);
        add(e_prime[i], beta[i], e_hat[i]);
        divide(e_hat[i], CURVE_ORDER, CURVE_ORDER);
    }
    mirkill(X);
    mirkill(Y);

    for(int i=0;i<n_credential_show_times;i++) {
        epoint_free(Psi_tilde[i]);
    }

#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Holder::BBZKP_step3 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Holder::BBZKP_step3 Elapsed time: "<< time << " ms" << endl;
#endif
    return 0;
}

int P256_Holder::BBZKP_step5(
        big *s_prime,
        big *s_hat,
        big *alpha,
        epoint **A_prime, 
        epoint **A_bar,
        big *e_prime,
        big *eta,
        double &time)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
    // cout<<"Holder::BBZKP_step5 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    // Big p = pfc->order();
    // G1 Psi_bar[n_credential_show_times];
    // for(int i=0;i<n_credential_show_times;i++) {
    //     s_prime[i] = s_hat[i] - alpha[i];
    //     G1 A_prime_s_prime = pfc->mult(A_prime[i], s_prime[i]);
    //     G1 A_bar_e_prime = pfc->mult(A_bar[i], e_prime[i]);
    //     Psi_bar[i] = A_prime_s_prime + A_bar_e_prime;
    //     pfc->start_hash();
    //     pfc->add_to_hash(A_prime[i]);
    //     pfc->add_to_hash(A_bar[i]);
    //     pfc->add_to_hash(Psi_bar[i]);
    //     Big e_prime_2 = pfc->finish_hash_to_group();
    // #ifdef DEBUG_INFO
    //     cout << "e_prime_2 = " << e_prime_2 << endl;
    //     cout << "e_prime[ " << i << "]=" << e_prime[i] << endl;
    // #endif
    //     if(e_prime_2 == e_prime[i]) {
    //         // printf("BBZKP_step5 e_prime_2 == e_prime[%d]\n", i);
    //     } else {
    //         printf("BBZKP_step5 e_prime_2 != e_prime[%d]\n", i);
    //         return 3;
    //     }
    // }
    epoint *Psi_bar[n_credential_show_times];
    epoint *A_prime_s_prime = epoint_init();
    epoint *A_bar_e_prime = epoint_init();
    unsigned char hashBuf[2048]; int L=0;
    memset(hashBuf, 0x00, sizeof(hashBuf));
    big X=mirvar(0);
    big Y=mirvar(0);
    big e_prime_2 = mirvar(0);
    for(int i=0;i<n_credential_show_times;i++) {
        Psi_bar[i] = epoint_init();
        subtract(s_hat[i], alpha[i], s_prime[i]);
        divide(s_hat[i], CURVE_ORDER, CURVE_ORDER);
        ecurve_mult(s_prime[i], A_prime[i], A_prime_s_prime);
        ecurve_mult(e_prime[i], A_bar[i], A_bar_e_prime);
        epoint_copy(A_prime_s_prime, Psi_bar[i]);
        ecurve_add(A_bar_e_prime, Psi_bar[i]);
        memset(hashBuf, 0x00, sizeof(hashBuf));
        L=0;
        epoint_get(A_prime[i], X, Y);
        L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
        L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
        epoint_get(A_bar[i], X, Y);
        L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
        L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
        epoint_get(Psi_bar[i], X, Y);
        L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
        L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
        e_prime_2 = HashToBig(mip, &CURVE_ORDER, hashBuf, L);
#ifdef DEBUG_INFO
        // cout << "e_prime_2 = " << e_prime_2 << endl;
        // cout << "e_prime[ " << i << "]=" << e_prime[i] << endl;
        printf("e_prime_2 = ");
        PrintBig(e_prime_2);
        printf("e_prime[%d] = ", i);
        PrintBig(e_prime[i]);
#endif
        if(mr_compare(e_prime_2, e_prime[i]) == 0) {
#ifdef DEBUG_INFO
            printf("BBZKP_step5 e_prime_2 == e_prime[%d]\n", i);
#endif
        } else {
            printf("BBZKP_step5 e_prime_2 != e_prime[%d]\n", i);
            return 3;
        }
    }
    epoint_free(A_prime_s_prime);
    epoint_free(A_bar_e_prime);
    mirkill(X);
    mirkill(Y);
    mirkill(e_prime_2);

    // for(int i=0;i<n_credential_show_times;i++) {
    //     List_BBZKP.A_prime[i] = A_prime[i];
    //     List_BBZKP.A_bar[i] = A_bar[i];
    //     List_BBZKP.eta[i] = eta[i];
    //     (List_BBZKP.pai[i]).e_prime = e_prime[i];
    //     (List_BBZKP.pai[i]).s_prime = s_prime[i];
    // }
    for(int i=0;i<n_credential_show_times;i++) {
        epoint_copy(A_prime[i], List_BBZKP.A_prime[i]);
        epoint_copy(A_bar[i], List_BBZKP.A_bar[i]);
        copy(eta[i], List_BBZKP.eta[i]);
        copy(e_prime[i], (List_BBZKP.pai[i]).e_prime);
        copy(s_prime[i], (List_BBZKP.pai[i]).s_prime);
    }

    for(int i=0;i<n_credential_show_times;i++) {
        epoint_free(Psi_bar[i]);
    }

#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Holder::BBZKP_step5 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Holder::BBZKP_step5 Elapsed time: "<< time << " ms" << endl;
#endif
    return 0;
}

int P256_Holder::Presentation_SendMsg1(u_char *n_h, int n_h_size, double &time)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
    // cout<<"Holder::Presentation_SendMsg1 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    if (RAND_bytes(n_h, n_h_size) != 1) {
        printf("Random generation failed!\n");
        return 1;
    }
#ifdef DEBUG_INFO
    printf("n_h is \n");
    BIO_dump_fp(stdout, (const char *)n_h, n_h_size);
#endif

#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Holder::Presentation_SendMsg1 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Holder::Presentation_SendMsg1 Elapsed time: "<< time << " ms" << endl;
#endif
    return 0;
}

int P256_Holder::Presentation_RecvMsg4(
        u_char *n_h, int n_h_size,
        u_char *n_c, int n_c_size,
        u_char *n_v, int n_v_size,
        big *m, int m_size,
        epoint *Presentation_Holder_B,
        big *H0_B,
        epoint *Q,
        int *V, int V_size,
        int *H, int H_size,
        int List_BBZKP_index,
        ipk_t *ipk,
        epoint *d,
        Presentation_pai_prime_t *pai_prime,
        double &time
    )
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
    // cout<<"Holder::Presentation_RecvMsg4 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    int n_size = n_c_size + n_h_size;
    u_char n[n_size];
    memcpy(n, n_c, n_c_size);
    memcpy(n + n_c_size, n_h, n_h_size);

#ifdef DEBUG_INFO
    printf("n is \n");
    BIO_dump_fp(stdout, (const char *)n, n_size);
#endif
    /*
    step 2.
    */
    uint8_t ciphertext[128] = {0};
    uint8_t tag[128] = {0};
    unsigned char key[32];
    // to_binary(this->K, 16, (char*)key);
    // PRF(n, n_size, key, ciphertext, tag);
    memset(key, 0x00, sizeof(key));
    big_to_bytes(32, K, (char*)key, FALSE);
    PRF_P256(n, n_size, key, ciphertext, tag);
#ifdef DEBUG_INFO
    printf("Presentation_RecvMsg4 ciphertext is \n");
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
    cout<< "r:" << r << endl;
    printf("r:");
    PrintBig(r);
#endif
    // G1 h0_r = pfc->mult(h[0], r);
    // (*Presentation_Holder_B) = (*Q) + h0_r;
    // pfc->start_hash();
    // pfc->add_to_hash(*Presentation_Holder_B);
    // Big H0_Q_h0_r = pfc->finish_hash_to_group();
    epoint *h0_r = epoint_init();
    ecurve_mult(r, h[0], h0_r);
    epoint_copy(Q, Presentation_Holder_B);
    ecurve_add(h0_r, Presentation_Holder_B);
    unsigned char hashBuf[1024]; int L=0;
    memset(hashBuf, 0x00, sizeof(hashBuf));
    big X=mirvar(0);
    big Y=mirvar(0);
    epoint_get(Presentation_Holder_B, X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    big H0_Q_h0_r = mirvar(0);
    H0_Q_h0_r = HashToBig(mip, &CURVE_ORDER, hashBuf, L);
#ifdef DEBUG_INFO
    cout << "H0_Q_h0_r = " << H0_Q_h0_r << endl;
    cout << "H0_B="<< (*H0_B) << endl;
#endif
    if(mr_compare(H0_Q_h0_r, (*H0_B)) == 0) {
#ifdef DEBUG_INFO
        printf("RecvMsg4 H0_Q_h0_r == (*H0_B)\n");
#endif
    } else {
        printf("RecvMsg4 H0_Q_h0_r != (*H0_B)\n");
        return 3;
    }

    /*
    step 3.
    */
    

    int index[l_dimension];
    for(int i=0;i<l_dimension;i++) {
        index[i] = 0;
    }
    for(int i=0;i<V_size;i++) {
        index[V[i]] = 1;
    }
    for(int i=0,j=0;i<l_dimension;i++) {
        if(index[i] == 1) {
            continue;
        }
        H[j] = i;
        j++;
    }
#ifdef DEBUG_INFO
    printf("V is ");
    for(int i=0;i<V_size;i++) {
        printf("%d ", V[i]);
    }
    printf("\n");
    printf("H is ");
    for(int i=0;i<H_size;i++) {
        printf("%d ", H[i]);
    }
    printf("\n");
#endif
    /*
    step 4.
    */
    // Big r1 = List_BBZKP.eta[List_BBZKP_index];
    big r1 = mirvar(0);
    copy(List_BBZKP.eta[List_BBZKP_index], r1);
#ifdef DEBUG_INFO
    cout<< "r1 = " << r1 << endl;
    printf("r1 = ");
    PrintBig(r1);
#endif
    // Big r2;
    // pfc->random(r2);

    // Big r3 = inverse(r1, p);
    big r2 = mirvar(0);
    r2 = RandBig(mip, &CURVE_ORDER);
    big r3 = mirvar(0);    
    xgcd(r1, CURVE_ORDER, r3, NULL, NULL);
#ifdef DEBUG_INFO
    cout<< "r3 = " << r3 << endl;
    printf("r3 = ");
    PrintBig(r3);
#endif
    // Big r2_r3 = (r2 * r3) % p;
    // Big s1_tmp = (List_H.segma.s_bar - r2_r3) % p;
    // Big s1 = (s1_tmp - r) % p;
    big r2_r3 = mirvar(0);
    multiply(r2, r3, r2_r3);
    divide(r2_r3, CURVE_ORDER, CURVE_ORDER);
    big s1_tmp = mirvar(0);
    subtract(List_H.segma.s_bar, r2_r3, s1_tmp);
    divide(s1_tmp, CURVE_ORDER, CURVE_ORDER);
    big s1 = mirvar(0);
    subtract(s1_tmp, r, s1);
    divide(s1, CURVE_ORDER, CURVE_ORDER);


    /*
    step 5.
    */

    // G1 h0_s_bar = pfc->mult(h[0], List_H.segma.s_bar);
    epoint *h0_s_bar = epoint_init();
    ecurve_mult(List_H.segma.s_bar, h[0], h0_s_bar);

    // Big BIG_ZERO = 0;
    // G1 G1_ZERO = pfc->mult(*g, BIG_ZERO);
    // G1 h_m_pai = G1_ZERO;
    // for(int i=0;i<l_dimension;i++) {
    //     G1 h_m = pfc->mult(h[i + 1], m[i]);
    //     h_m_pai = h_m_pai + h_m;
    // }
    epoint *h_m_pai = epoint_init();
    epoint *h_m = epoint_init();
    for(int i=0;i<l_dimension;i++) {
        ecurve_mult(m[i], h[i + 1], h_m);
        ecurve_add(h_m, h_m_pai);
    }
    epoint_free(h_m);


    // G1 w_usk = pfc->mult(ipk->w, usk.z);
    // G1 g1_h0_s_bar = (*g1) + h0_s_bar;
    epoint *w_usk = epoint_init();
    ecurve_mult(usk.z, ipk->w, w_usk);
    epoint *g1_h0_s_bar = epoint_init();
    epoint_copy(g1, g1_h0_s_bar);
    ecurve_add(h0_s_bar, g1_h0_s_bar);


    // G1 Q_w_usk = (*Q) + w_usk;
    // G1 b_tmp = g1_h0_s_bar + Q_w_usk;
    // G1 b = b_tmp + h_m_pai;
    epoint *b = epoint_init();
    epoint_copy(Q, b);
    ecurve_add(w_usk, b);
    ecurve_add(g1_h0_s_bar, b);
    ecurve_add(h_m_pai, b);


    // G1 b_r1 = pfc->mult(b, r1);
    // Big r2_negate = r2;
    // r2_negate.negate();
    epoint *b_r1 = epoint_init();
    ecurve_mult(r1, b, b_r1);
    big r2_negate = mirvar(0);
    negify(r2, r2_negate);

    // G1 h0_r2_negate = pfc->mult(h[0], r2_negate);
    // (*d) = b_r1 + h0_r2_negate;
    epoint *h0_r2_negate = epoint_init();
    ecurve_mult(r2_negate, h[0], h0_r2_negate);
    epoint_copy(b_r1, d);
    ecurve_add(h0_r2_negate, d);

    /*
    step 6. 
    step 7
    */
    // (pai_prime->pai_i).e_prime = List_BBZKP.pai[List_BBZKP_index].e_prime;
    // (pai_prime->pai_i).s_prime = List_BBZKP.pai[List_BBZKP_index].s_prime;
    copy(List_BBZKP.pai[List_BBZKP_index].e_prime, (pai_prime->pai_i).e_prime);
    copy(List_BBZKP.pai[List_BBZKP_index].s_prime, (pai_prime->pai_i).s_prime);

    // Big usk_tilde;
    // Big e_tilde;
    // Big s1_tilde;
    // Big r2_tilde;
    // Big r3_tilde;
    // Big m_tilde[H_size];
    // pfc->random(usk_tilde);
    // pfc->random(e_tilde);
    // pfc->random(s1_tilde);
    // pfc->random(r2_tilde);
    // pfc->random(r3_tilde);
    // for(int i=0;i<H_size;i++) {
    //     pfc->random(m_tilde[i]);
    // }
    big usk_tilde;
    big e_tilde;
    big s1_tilde;
    big r2_tilde;
    big r3_tilde;
    big m_tilde[H_size];
    usk_tilde = RandBig(mip, &CURVE_ORDER);
    e_tilde = RandBig(mip, &CURVE_ORDER);
    s1_tilde = RandBig(mip, &CURVE_ORDER);
    r2_tilde = RandBig(mip, &CURVE_ORDER);
    r3_tilde = RandBig(mip, &CURVE_ORDER);
    for(int i=0;i<H_size;i++) {
        m_tilde[i] = RandBig(mip, &CURVE_ORDER);
    }

#ifdef DEBUG_INFO
    printf("n is \n");
    BIO_dump_fp(stdout, (const char *)n, n_size);
#endif
    // Big Big_n = from_binary(n_size, (char*)n);
    // Big Big_n = from_binary(n_size, (char*)n) % p; 
#ifdef DEBUG_INFO
    // cout<< "Big_n:" << Big_n << endl;
#endif
    // pfc->start_hash();
    // pfc->add_to_hash(Big_n);
    // pfc->add_to_hash(List_BBZKP.A_prime[List_BBZKP_index]);
    // pfc->add_to_hash(List_BBZKP.A_bar[List_BBZKP_index]);
    // pfc->add_to_hash(*d);
    // (pai_prime->pai_bar).c = pfc->finish_hash_to_group();

    // unsigned char hashBuf[1024]; int L=0;
    memset(hashBuf, 0x00, sizeof(hashBuf));
    L = 0;
    memcpy(hashBuf+L, n, n_size);
    L += n_size;
    epoint_get(List_BBZKP.A_prime[List_BBZKP_index], X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    epoint_get(List_BBZKP.A_bar[List_BBZKP_index], X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    epoint_get(d, X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    (pai_prime->pai_bar).c = HashToBig(mip, &CURVE_ORDER, hashBuf, L);

    // Big c_usk = ((pai_prime->pai_bar).c * usk.z) % p;
    // (pai_prime->pai_bar).usk_bar = (usk_tilde - c_usk ) % p;
    big c_usk = mirvar(0);
    multiply((pai_prime->pai_bar).c, usk.z, c_usk);
    divide(c_usk, CURVE_ORDER, CURVE_ORDER);
    subtract(usk_tilde, c_usk, (pai_prime->pai_bar).usk_bar);
    divide((pai_prime->pai_bar).usk_bar, CURVE_ORDER, CURVE_ORDER);


    // Big c_e = ((pai_prime->pai_bar).c * List_H.segma.e) % p;
    // (pai_prime->pai_bar).e_bar = (e_tilde - c_e) % p;
    big c_e = mirvar(0);
    multiply((pai_prime->pai_bar).c, List_H.segma.e, c_e);
    divide(c_e, CURVE_ORDER, CURVE_ORDER);
    subtract(e_tilde, c_e, (pai_prime->pai_bar).e_bar);
    divide((pai_prime->pai_bar).e_bar, CURVE_ORDER, CURVE_ORDER);

    // Big c_s1 = ((pai_prime->pai_bar).c * s1) % p;
    // (pai_prime->pai_bar).s1_bar = (s1_tilde - c_s1) % p;
    big c_s1 = mirvar(0);
    multiply((pai_prime->pai_bar).c, s1, c_s1);
    divide(c_s1, CURVE_ORDER, CURVE_ORDER);
    subtract(s1_tilde, c_s1, (pai_prime->pai_bar).s1_bar);
    divide((pai_prime->pai_bar).s1_bar, CURVE_ORDER, CURVE_ORDER);

    // Big c_r2 = ((pai_prime->pai_bar).c * r2) % p;
    // (pai_prime->pai_bar).r2_bar = (r2_tilde - c_r2) % p;
    big c_r2 = mirvar(0);
    multiply((pai_prime->pai_bar).c, r2, c_r2);
    divide(c_r2, CURVE_ORDER, CURVE_ORDER);
    subtract(r2_tilde, c_r2, (pai_prime->pai_bar).r2_bar);
    divide((pai_prime->pai_bar).r2_bar, CURVE_ORDER, CURVE_ORDER);

    // Big c_r3 = ((pai_prime->pai_bar).c * r3) % p;
    // (pai_prime->pai_bar).r3_bar = (r3_tilde - c_r3) % p;
    big c_r3 = mirvar(0);
    multiply((pai_prime->pai_bar).c, r3, c_r3);
    divide(c_r3, CURVE_ORDER, CURVE_ORDER);
    subtract(r3_tilde, c_r3, (pai_prime->pai_bar).r3_bar);
    divide((pai_prime->pai_bar).r3_bar, CURVE_ORDER, CURVE_ORDER);

    // for(int i=0;i<H_size;i++) {
    //     Big c_m = ((pai_prime->pai_bar).c * m[H[i]]) % p;
    //     (pai_prime->pai_bar).m_bar[i] = (m_tilde[i] - c_m) % p;
    // }
    big c_m = mirvar(0);
    for(int i=0;i<H_size;i++) {
        multiply((pai_prime->pai_bar).c, m[H[i]], c_m);
        divide(c_m, CURVE_ORDER, CURVE_ORDER);
        subtract(m_tilde[i], c_m, (pai_prime->pai_bar).m_bar[i]);
        divide((pai_prime->pai_bar).m_bar[i], CURVE_ORDER, CURVE_ORDER);
    }
    mirkill(c_m);

    // Big e_tilde_negate = e_tilde;
    // e_tilde_negate.negate();
    // G1 A_prime_e_tilde_negate = 
    //     pfc->mult(List_BBZKP.A_prime[List_BBZKP_index], e_tilde_negate);
    // G1 h0_r2_tilde = pfc->mult(h[0], r2_tilde);
    // (pai_prime->pai_bar).Gamma_tilde_1 = A_prime_e_tilde_negate + h0_r2_tilde;
    big e_tilde_negate = mirvar(0);
    negify(e_tilde, e_tilde_negate);
    epoint *A_prime_e_tilde_negate = epoint_init();
    ecurve_mult(e_tilde_negate, List_BBZKP.A_prime[List_BBZKP_index], 
        A_prime_e_tilde_negate);
    epoint *h0_r2_tilde = epoint_init();
    ecurve_mult(r2_tilde, h[0], h0_r2_tilde);
    epoint_copy(A_prime_e_tilde_negate, (pai_prime->pai_bar).Gamma_tilde_1);
    ecurve_add(h0_r2_tilde, (pai_prime->pai_bar).Gamma_tilde_1);



    // Big r3_tilde_negate = r3_tilde;
    // r3_tilde_negate.negate();
    big r3_tilde_negate = mirvar(0);
    negify(r3_tilde, r3_tilde_negate);

    // G1 d_r3_tilde_negate = pfc->mult(*d, r3_tilde_negate);
    epoint *d_r3_tilde_negate = epoint_init();
    ecurve_mult(r3_tilde_negate, d, d_r3_tilde_negate);

    // G1 h0_s1_tilde = pfc->mult(h[0], s1_tilde);
    epoint *h0_s1_tilde = epoint_init();
    ecurve_mult(s1_tilde, h[0], h0_s1_tilde);

    // G1 w_usk_tilde = pfc->mult(ipk->w, usk_tilde);
    epoint *w_usk_tilde = epoint_init();
    ecurve_mult(usk_tilde, ipk->w, w_usk_tilde);

    // G1 h_m_tilde_pai = G1_ZERO;
    // for(int i=0;i<H_size;i++) {
    //     G1 h_m_tilde = pfc->mult(h[H[i] + 1], m_tilde[i]);
    //     h_m_tilde_pai = h_m_tilde_pai + h_m_tilde;
    // }
    epoint *h_m_tilde_pai = epoint_init();
    epoint *h_m_tilde = epoint_init();
    for(int i=0;i<H_size;i++) {
        ecurve_mult(m_tilde[i], h[H[i] + 1], h_m_tilde);
        ecurve_add(h_m_tilde, h_m_tilde_pai);
    }
    epoint_free(h_m_tilde);

    
    // G1 d_r3_tilde_negate_h0_s1_tilde = d_r3_tilde_negate + h0_s1_tilde;
    // G1 w_usk_tilde_h_m_tilde_pai = w_usk_tilde + h_m_tilde_pai;
    // (pai_prime->pai_bar).Gamma_tilde_2 = d_r3_tilde_negate_h0_s1_tilde + w_usk_tilde_h_m_tilde_pai;
    epoint_copy(d_r3_tilde_negate, (pai_prime->pai_bar).Gamma_tilde_2);
    ecurve_add(h0_s1_tilde, (pai_prime->pai_bar).Gamma_tilde_2);
    ecurve_add(w_usk_tilde, (pai_prime->pai_bar).Gamma_tilde_2);
    ecurve_add(h_m_tilde_pai, (pai_prime->pai_bar).Gamma_tilde_2);
#ifdef DEBUG_INFO
    printf("**************Presentation_RecvMsg4 debug start************\n");
    big e_negate = mirvar(0);
    negify(List_H.segma.e, e_negate);
    epoint *A_prime_i_e_negate = epoint_init();
    ecurve_mult(e_negate, List_BBZKP.A_prime[List_BBZKP_index], A_prime_i_e_negate);
    epoint *h0_r2 = epoint_init();
    ecurve_mult(r2, h[0], h0_r2);
    epoint *v_right = epoint_init();
    epoint_copy(A_prime_i_e_negate, v_right);
    ecurve_add(h0_r2, v_right);


    big BIG_ONE = mirvar(1);
    big One_negate = mirvar(0);
    negify(BIG_ONE, One_negate);
    epoint *d_One_negate = epoint_init();
    ecurve_mult(One_negate, d, d_One_negate);
    epoint *A_bar_i_d = epoint_init();
    epoint_copy(List_BBZKP.A_bar[List_BBZKP_index], A_bar_i_d);
    ecurve_add(d_One_negate, A_bar_i_d);
    printf("A_bar_i_d = ");
    PrintG1(A_bar_i_d);
    printf("v_right = ");
    PrintG1(v_right);
    if(epoint_comp(A_bar_i_d, v_right)) {
        printf("A_bar_i_d == v_right\n");
    } else {
        printf("A_bar_i_d != v_right\n");
        return 3;
    }



    printf("**************Presentation_RecvMsg4 debug end  ************\n");

#endif
    
    mirkill(r);
    mirkill(X);
    mirkill(Y);
    mirkill(H0_Q_h0_r);
    mirkill(r1);
    mirkill(r2);
    mirkill(r3);
    mirkill(r2_r3);
    mirkill(s1_tmp);
    mirkill(s1);
    mirkill(r2_negate);
    mirkill(usk_tilde);
    mirkill(e_tilde);
    mirkill(s1_tilde);
    mirkill(r2_tilde);
    mirkill(r3_tilde);
    for(int i=0;i<H_size;i++) {
        mirkill(m_tilde[i]);
    }
    mirkill(c_usk);
    mirkill(c_e);
    mirkill(c_s1);
    mirkill(c_r2);
    mirkill(c_r3);
    mirkill(e_tilde_negate);
    mirkill(r3_tilde_negate);

    epoint_free(h0_r);
    epoint_free(h0_s_bar);
    epoint_free(h_m_pai);
    epoint_free(w_usk);
    epoint_free(g1_h0_s_bar);
    epoint_free(b);
    epoint_free(b_r1);
    epoint_free(h0_r2_negate);
    epoint_free(A_prime_e_tilde_negate);
    epoint_free(h0_r2_tilde);
    epoint_free(d_r3_tilde_negate);
    epoint_free(h0_s1_tilde);
    epoint_free(w_usk_tilde);
    epoint_free(h_m_tilde_pai);


#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Holder::Presentation_RecvMsg4 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Holder::Presentation_RecvMsg4 Elapsed time: "<< time << " ms" << endl;
#endif
    return 0;
}

int P256_Holder::Presentation_SendMsg5(
    epoint *A_prime_i,
    epoint *A_bar_i,
    epoint *d,
    Presentation_pai_prime_t *pai_prime
)
{
    return 0;
}

