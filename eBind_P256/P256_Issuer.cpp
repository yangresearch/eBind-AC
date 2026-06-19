#include "P256_Issuer.h"

P256_Issuer::P256_Issuer()
{
}

P256_Issuer::P256_Issuer(miracl *m, epoint *g, epoint *g1, epoint **h, 
        big *CURVE_ORDER)
{

    // this->pfc = p;
    this->mip = m;

    // this->g = g;
    this->g = epoint_init();
    epoint_copy(g, this->g);

    this->g1 = g1;
    this->g1 = epoint_init();
    epoint_copy(g1, this->g1);
    
    this->h = h;

    this->CURVE_ORDER = mirvar(0);
    copy(*CURVE_ORDER, this->CURVE_ORDER);
}

P256_Issuer::~P256_Issuer()
{
    epoint_free(g);
    epoint_free(g1);
    mirkill(CURVE_ORDER);
}

// bool P256_Issuer::setPFC(PFC *p)
// {
//     this->pfc = p;
//     return true;
// }
bool P256_Issuer::setG(epoint *g)
{
    if(g != NULL) {
        epoint_free(g);
    }
    this->g = epoint_init();
    epoint_copy(g, this->g);
    return true;
}

int P256_Issuer::IKeyGen()
{
    // pfc->random(isk.x);
    isk.x = RandBig(mip, &CURVE_ORDER);

    // ipk.w = pfc->mult(*g, isk.x);
    ecurve_mult(isk.x, g, ipk.w);
#ifdef DEBUG_INFO
    cout<< "isk is :" << endl;
    // cout<< "\tx = " << isk.x << endl;
    printf("\tx = ");
    PrintBig(isk.x);

    cout<< "ipk is :" << endl;
    // cout<< "\tw = " << ipk.w.g << endl;
    printf("\tw = ");
    PrintG1(ipk.w);
#endif
    return 0;
}

int P256_Issuer::CKeyGen(big *uid, big *K, epoint *Q){
    // pfc->random(*uid);
    (*uid) = RandBig(mip, &CURVE_ORDER);

    // pfc->start_hash();
    // pfc->add_to_hash(*uid);
    // Big S=pow((Big)2,pfc->S);
    // (*K) = pfc->finish_hash_to_group() % S;

    unsigned char hashBuf[1024]; int L=0;
    memset(hashBuf, 0x00, sizeof(hashBuf));
    L += big_to_bytes(32, *uid, (char *)hashBuf+L, TRUE);
    (*K) = HashToBig(mip, &CURVE_ORDER, hashBuf, L);
    big S = mirvar(0);
    big TWO = mirvar(2);
    power(TWO, AES_SECURITY, S, S);
    divide(*K, S, S);

    // (*Q) = pfc->mult(h[1], *uid);
    ecurve_mult((*uid), h[1], Q);


    mirkill(S);
    mirkill(TWO);
#ifdef DEBUG_INFO
    char key[32];
    // to_binary(*K, 16, key);    
    memset(key, 0x00, sizeof(key));
    big_to_bytes(32, *K, (char*)key, FALSE);
    cout << "K is: " << *K << endl;
    printf("key:");
    printf("key[%d] is:\n", 32);
    BIO_dump_fp(stdout, (const char *)key, 32);
    // cout<< "Q is:" << Q->g << endl;
    printf("Q is:");
    PrintG1(Q);
#endif
    return 0;
}


int P256_Issuer::getIpk(ipk_t *ipk)
{
    // ipk->w = this->ipk.w;
    epoint_copy(this->ipk.w, ipk->w);
    return 0;
}

int P256_Issuer::Join_SendMsg1(u_char *n_I, int n_I_size, double &time)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
    // cout<<"Issuer::Join_SendMsg1 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    if (RAND_bytes(n_I, n_I_size) != 1) {
        printf("Random generation failed!\n");
        return 1;
    }
#ifdef DEBUG_INFO
    printf("n_I is :\n");
    BIO_dump_fp(stdout, (const char *)n_I, n_I_size);
#endif

#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Issuer::Join_SendMsg1 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Issuer::Join_SendMsg1 Elapsed time: "<< time << " ms" << endl;
#endif

    return 0;
}

int P256_Issuer::Join_RecvMsg2(u_char *n_c, int n_c_size,
    epoint *B, 
    join_card_pai_t *pai)
{
    return 0;
}

int P256_Issuer::Join_SendMsg3(u_char *n_c, int n_c_size,
    epoint *B, 
    join_card_pai_t *pai)
{
    return 0;
}

int P256_Issuer::Join_Verify_x_pai(
    u_char *n_I, int n_I_size,
    epoint *B, 
    join_card_pai_t *pai)
{
/*
    verify(x, pai)
    */
    // Big p = pfc->order();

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
    // Big c = pfc->finish_hash_to_group();
    unsigned char hashBuf[1024]; int L=0;
    memset(hashBuf, 0x00, sizeof(hashBuf));
    big X=mirvar(0);
    big Y=mirvar(0);
    L += big_to_bytes(32, Big_n_I, (char *)hashBuf+L, TRUE);
    epoint_get(B, X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    big c = HashToBig(mip, &CURVE_ORDER, hashBuf, L);

#ifdef DEBUG_INFO
    // cout << "c=" << c << endl;
    printf("c=");
    PrintBig(c);
#endif
    if(mr_compare(c, pai->c)==0) {
#ifdef DEBUG_INFO
        printf("Join Verify(x, pai) c == H0(n_I, B)\n");
#endif
    } else {
        printf("Join Verify(x, pai) c != H0(n_I, B)\n");
        return 2;
    }

    // Big uid_bar_negate = pai->uid_bar;
    // uid_bar_negate.negate();
    // G1 h1_uid_bar_negate = pfc->mult(h[1], uid_bar_negate);
    big uid_bar_negate = mirvar(0);
    // subtract(CURVE_ORDER, pai->uid_bar, uid_bar_negate);
    negify(pai->uid_bar, uid_bar_negate);
    epoint * h1_uid_bar_negate = epoint_init();
    ecurve_mult(uid_bar_negate, h[1], h1_uid_bar_negate);


    // Big r_bar_negate = pai->r_bar;
    // r_bar_negate.negate();
    // G1 h0_r_bar_negate = pfc->mult(h[0], r_bar_negate);
    big r_bar_negate = mirvar(0);
    // subtract(CURVE_ORDER, pai->r_bar, r_bar_negate);
    negify(pai->r_bar, r_bar_negate);
#ifdef DEBUG_INFO
    printf("pai->r_bar=");
    PrintBig(pai->r_bar);
    printf("r_bar_negate=");
    PrintBig(r_bar_negate);
    printf("B:");
    PrintG1(B);
    printf("pai->Gamma_tilde:");
    PrintG1(pai->Gamma_tilde);
    printf("h[0]:");
    PrintG1(h[0]);
    printf("h[1]:");
    PrintG1(h[1]);
#endif
    epoint * h0_r_bar_negate = epoint_init();
    ecurve_mult(r_bar_negate, h[0], h0_r_bar_negate);

    // G1 B_c_2 = pai->Gamma_tilde + h1_uid_bar_negate;
    // B_c_2 = B_c_2 + h0_r_bar_negate;
    epoint * B_c_2 = epoint_init();
    epoint_copy((epoint*)pai->Gamma_tilde, B_c_2);
    ecurve_add(h1_uid_bar_negate, B_c_2);
    ecurve_add(h0_r_bar_negate, B_c_2);

    // G1 B_c = pfc->mult(*B, pai->c);
    epoint * B_c = epoint_init();
    ecurve_mult(pai->c, B, B_c);


#ifdef DEBUG_INFO
    // cout<<"B_c_2 is:" << B_c_2.g << endl;
    // cout<<"B_c is:" << B_c.g << endl;
    printf("B_c_2 is:");
    PrintG1(B_c_2);
    printf("B_c is:");
    PrintG1(B_c);
#endif
    if(epoint_comp(B_c_2, B_c)) {
#ifdef DEBUG_INFO
        printf("Join Verify(x, pai) B_c_2 == B_c\n");
#endif
    } else {
        printf("Join Verify(x, pai) B_c_2 != B_c\n");
        return 2;
    }
    return 0;
}

int P256_Issuer::Join_Verify_x_prime_pai_prime(upk_t *upk, epoint *C,
    int *H, int H_size, 
    int *I, int I_size,
    u_char *n_I, int n_I_size,
    epoint *B, 
    epoint *Q,
    big *m, int m_size,
    join_hold_pai_prime_t *pai_prime)
{
    /*
    verify(x_prime, pai_prime)
    */
    // Big p = pfc->order();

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
    // pfc->add_to_hash(upk->Z);
    // pfc->add_to_hash(*C);
    // for(int i=0;i<H_size;i++) {
    //     Big big_tmp = H[i];
    //     pfc->add_to_hash(big_tmp);
    // }
    // Big c = pfc->finish_hash_to_group();

    unsigned char hashBuf[2048]; int L=0;
    memset(hashBuf, 0x00, sizeof(hashBuf));
    big X=mirvar(0);
    big Y=mirvar(0);
    L += big_to_bytes(32, Big_n_I, (char *)hashBuf+L, TRUE);
    epoint_get(upk->Z, X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    epoint_get(C, X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    big big_tmp = mirvar(0);
    for(int i=0;i<H_size;i++) {
        convert(H[i], big_tmp);
        L += big_to_bytes(32, big_tmp, (char *)hashBuf+L, TRUE);
    }
    big c = HashToBig(mip, &CURVE_ORDER, hashBuf, L);

#ifdef DEBUG_INFO
    // cout << "c=" << c << endl;
    printf("c=");
    PrintBig(c);
    printf("pai_prime->c=");
    PrintBig(pai_prime->c);
#endif
    if(mr_compare(c, pai_prime->c) == 0) {
#ifdef DEBUG_INFO
        printf("join Verify(x', pai') c == pai_prime->c\n");
#endif
    } else {
        printf("join Verify(x', pai') c != pai_prime->c\n");
        return 3;
    }

    // G1 g_usk_bar = pfc->mult(*g, pai_prime->usk_bar);
    epoint *g_usk_bar = epoint_init();
    ecurve_mult(pai_prime->usk_bar, g, g_usk_bar);

    // G1 upk_c = pfc->mult(upk->Z, pai_prime->c);
    epoint *upk_c = epoint_init();
    ecurve_mult(pai_prime->c, upk->Z, upk_c);

    // G1 g_usk_bar_upk_c = g_usk_bar + upk_c;
    epoint * g_usk_bar_upk_c = epoint_init();
    epoint_copy((epoint*)g_usk_bar, g_usk_bar_upk_c);
    ecurve_add(upk_c, g_usk_bar_upk_c);

#ifdef DEBUG_INFO
    // cout<< " g_usk_bar_upk_c is:" << g_usk_bar_upk_c.g << endl;
    // cout<< " pai_prime->upk_tilde is:" << pai_prime->upk_tilde.g << endl;
    printf("g_usk_bar_upk_c is:");
    PrintG1(g_usk_bar_upk_c);
    printf("pai_prime->upk_tilde is:");
    PrintG1(pai_prime->upk_tilde);
#endif
    if(epoint_comp(g_usk_bar_upk_c, pai_prime->upk_tilde)) {
#ifdef DEBUG_INFO
        printf("join Verify(x', pai') g_usk_bar_upk_c == pai_prime->upk_tilde\n");
#endif
    } else {
        printf("join Verify(x', pai') g_usk_bar_upk_c != pai_prime->upk_tilde\n");
        return 3;
    }

    // Big r_bar_negate = pai_prime->r_bar;
    // r_bar_negate.negate();
    // G1 h0_r_bar_negate = pfc->mult(h[0], r_bar_negate);
    // G1 Gamma_tilde_1_h0_r_bar_negate = pai_prime->Gamma_tilde_1 + h0_r_bar_negate;

    big r_bar_negate = mirvar(0);
    negify(pai_prime->r_bar, r_bar_negate);
    epoint * h0_r_bar_negate = epoint_init();
    ecurve_mult(r_bar_negate, h[0], h0_r_bar_negate);
    epoint * Gamma_tilde_1_h0_r_bar_negate = epoint_init();
    epoint_copy((epoint*)pai_prime->Gamma_tilde_1, Gamma_tilde_1_h0_r_bar_negate);
    ecurve_add(h0_r_bar_negate, Gamma_tilde_1_h0_r_bar_negate);
    
#ifdef DEBUG_INFO
    // cout << "Gamma_tilde_1_h0_r_bar_negate is: " << Gamma_tilde_1_h0_r_bar_negate.g << endl;
    printf("pai_prime->r_bar is:");
    PrintBig(pai_prime->r_bar);
    printf("r_bar_negate is:");
    PrintBig(r_bar_negate);
    printf("h[0] is:");
    PrintG1(h[0]);
    printf("pai_prime->Gamma_tilde_1 is:");
    PrintG1(pai_prime->Gamma_tilde_1);
    printf("Gamma_tilde_1_h0_r_bar_negate is:");
    PrintG1(Gamma_tilde_1_h0_r_bar_negate);
#endif
    // Big BIG_MINUS_ONE = -1; 
    big BIG_ONE = mirvar(1);
    // big BIG_MINUS_ONE = mirvar(0);
    // negify(BIG_ONE, BIG_MINUS_ONE);
    big BIG_MINUS_ONE = mirvar(-1);
#ifdef DEBUG_INFO
    printf("BIG_ONE is:");
    PrintBig(BIG_ONE);
    printf("BIG_MINUS_ONE is:");
    PrintBig(BIG_MINUS_ONE);
    printf("pai_prime->c is:");
    PrintBig(pai_prime->c);
    printf("Q is:");
    PrintG1(Q);
    printf("B is:");
    PrintG1(B);
#endif
    // G1 Q_minus_one = pfc->mult(*Q, BIG_MINUS_ONE);
    epoint * Q_minus_one = epoint_init();
    ecurve_mult(BIG_MINUS_ONE, Q, Q_minus_one);


    // G1 B_Q_minus_one = (*B) + Q_minus_one;
    epoint * B_Q_minus_one = epoint_init();
    epoint_copy((epoint*)B, B_Q_minus_one);
    ecurve_add(Q_minus_one, B_Q_minus_one);
#ifdef DEBUG_INFO
    printf("Q_minus_one is:");
    PrintG1(Q_minus_one);
    printf("B_Q_minus_one is:");
    PrintG1(B_Q_minus_one);
#endif
    // G1 B_Q_minus_one_c = pfc->mult(B_Q_minus_one, pai_prime->c);
    epoint * B_Q_minus_one_c = epoint_init();
    ecurve_mult(pai_prime->c, B_Q_minus_one, B_Q_minus_one_c);
#ifdef DEBUG_INFO
    // cout << "B_Q_minus_one_c is: " << B_Q_minus_one_c.g << endl;
    printf("B_Q_minus_one_c is:");
    // PrintG1(B_Q_minus_one_c);
#endif
    if(epoint_comp(Gamma_tilde_1_h0_r_bar_negate, B_Q_minus_one_c)) {
#ifdef DEBUG_INFO
        printf("join Verify(x', pai') Gamma_tilde_1_h0_r_bar_negate == B_Q_minus_one_c\n");
#endif
    } else {
        printf("join Verify(x', pai') Gamma_tilde_1_h0_r_bar_negate != B_Q_minus_one_c\n");
        return 3;
    }

    // Big s_bar_prime_negate = pai_prime->s_bar_prime;
    // s_bar_prime_negate.negate();
    // G1 h0_s_bar_prime_negate = pfc->mult(h[0], s_bar_prime_negate);
    big s_bar_prime_negate = mirvar(0);
    negify(pai_prime->s_bar_prime, s_bar_prime_negate);
    epoint * h0_s_bar_prime_negate = epoint_init();
    ecurve_mult(s_bar_prime_negate, h[0], h0_s_bar_prime_negate);
    
#ifdef DEBUG_INFO
    // cout << "h0_s_bar_prime_negate is:" << h0_s_bar_prime_negate.g << endl;
    printf("h0_s_bar_prime_negate is:");
    printf("***debug 01 :\n");
    // PrintG1(h0_s_bar_prime_negate);
    printf("***debug 02:\n");
#endif
    // Big usk_bar_negate = pai_prime->usk_bar;
    // usk_bar_negate.negate();
    // G1 w_usk_bar_negate = pfc->mult(ipk.w, usk_bar_negate);

    big usk_bar_negate = mirvar(0);
    negify(pai_prime->usk_bar, usk_bar_negate);
#ifdef DEBUG_INFO
    printf("pai_prime->usk_bar is:");
    PrintBig(pai_prime->usk_bar);
    printf("usk_bar_negate is:");
    PrintBig(usk_bar_negate);
    printf("ipk.w is:");
    PrintG1(ipk.w);
#endif
    epoint * w_usk_bar_negate = epoint_init();
    ecurve_mult(usk_bar_negate, ipk.w, w_usk_bar_negate);

#ifdef DEBUG_INFO
    // cout << "w_usk_bar_negate is:" << w_usk_bar_negate.g << endl;
    printf("w_usk_bar_negate is:");
    // PrintG1(w_usk_bar_negate);
    printf("***debug 0:");
    printf("***debug 0005:\n");
#endif
    // Big BIG_ZERO = 0;
    // G1 G1_ZERO = pfc->mult(*g, BIG_ZERO);
    // G1 h_m_bar_negate_pai = G1_ZERO;
    // for(int i=0;i<H_size;i++) {
    //     Big m_bar_negate = pai_prime->m_bar[i];
    //     m_bar_negate.negate();
    //     G1 h_m_bar_negate = pfc->mult(h[H[i]+1], m_bar_negate);
    //     h_m_bar_negate_pai = h_m_bar_negate_pai + h_m_bar_negate;
    // }
    epoint *h_m_bar_negate_pai = epoint_init(); 
    big m_bar_negate = mirvar(0);
    epoint *h_m_bar_negate = epoint_init(); 
    for (int i=0; i<H_size; i++){
        negify(pai_prime->m_bar[i], m_bar_negate);
        ecurve_mult(m_bar_negate, h[H[i]+1], h_m_bar_negate);
        ecurve_add(h_m_bar_negate, h_m_bar_negate_pai); 
    }
    epoint_free(h_m_bar_negate);
    mirkill(m_bar_negate);

#ifdef DEBUG_INFO   
    // cout << "h_m_bar_negate_pai is:" << h_m_bar_negate_pai.g << endl;
    // cout << "pai_prime->Gamma_tilde_2 is:" << pai_prime->Gamma_tilde_2.g << endl;
    printf("h_m_bar_negate_pai is:");
    PrintG1(h_m_bar_negate_pai);
    printf("pai_prime->Gamma_tilde_2 is:");
    PrintG1(pai_prime->Gamma_tilde_2);
#endif
    // G1 C_c_tmp1 = pai_prime->Gamma_tilde_2 + h0_s_bar_prime_negate;
    // G1 C_c_tmp2 = w_usk_bar_negate + h_m_bar_negate_pai;
    // G1 C_c_tmp = C_c_tmp1 + C_c_tmp2;
    epoint * C_c_tmp = epoint_init();
    epoint_copy((epoint*)pai_prime->Gamma_tilde_2, C_c_tmp);
    ecurve_add(h0_s_bar_prime_negate, C_c_tmp);
    ecurve_add(w_usk_bar_negate, C_c_tmp);
    ecurve_add(h_m_bar_negate_pai, C_c_tmp);


    // G1 C_c = pfc->mult(*C, pai_prime->c);
    epoint * C_c = epoint_init();
    ecurve_mult(pai_prime->c, C, C_c);
#ifdef DEBUG_INFO
    // cout<< "C_c_tmp is:" << C_c_tmp.g << endl;
    // cout<< "C is:" << C->g << endl;
    // cout<< "C_c is:" << C_c.g << endl;
    printf("C_c_tmp is:");
    PrintG1(C_c_tmp);
    printf("C is:");
    PrintG1(C);
    printf("C_c is:");
    PrintG1(C_c);
#endif
    if(epoint_comp(C_c_tmp, C_c)) {
#ifdef DEBUG_INFO
        printf("join Verify(x', pai') C_c_tmp == C_c\n");
#endif
    } else {
        printf("join Verify(x', pai') C_c_tmp != C_c\n");
        return 3;
    }

    mirkill(Big_n_I);
    mirkill(X);
    mirkill(Y);
    mirkill(c);
    mirkill(big_tmp);
    mirkill(r_bar_negate);
    mirkill(BIG_ONE);
    mirkill(BIG_MINUS_ONE);
    mirkill(s_bar_prime_negate);
    mirkill(usk_bar_negate);


    epoint_free(g_usk_bar);
    epoint_free(upk_c);
    epoint_free(Q_minus_one);
    epoint_free(B_Q_minus_one_c);
    epoint_free(h0_s_bar_prime_negate);
    epoint_free(w_usk_bar_negate);
    epoint_free(h_m_bar_negate_pai);
    epoint_free(C_c_tmp);
    epoint_free(C_c);


    return 0;
}

int P256_Issuer::Join_RecvMsg4(upk_t *upk, epoint *C,
    int *H, int H_size, 
    int *I, int I_size,
    u_char *n_I, int n_I_size,
    epoint *B, 
    epoint *Q,
    big *m, int m_size,
    join_card_pai_t *pai,
    join_hold_pai_prime_t *pai_prime,
    big *e,
    big *s,
    epoint *A,
    join_hold_pai_tilde_t *pai_tilde,
    double &time)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    double ms;
    // cout<<"Issuer::Join_RecvMsg4 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    int L_size = H_size + I_size;
    int L[L_size];
    for(int i=0;i<L_size;i++) {
        L[i] = 0;
    }
    for(int i=0;i<I_size;i++) {
        L[I[i]] = 1;
    }
    for(int i=0;i<H_size;i++) {
        L[H[i]] = 1;
    }
    for(int i=0;i<L_size;i++) {
        if(L[i] == 0) {
            printf("H != L\\I\n");
            return 1;
        }
    }

    if(Join_Verify_x_pai(n_I, n_I_size, B,  pai) != 0)
    {
        cout<< "Verify_x_pai fail" << endl;
        return 1;
    }

    if(Join_Verify_x_prime_pai_prime(upk, C,
        H, H_size, 
        I, I_size,
        n_I, n_I_size,
        B, 
        Q,
        m, m_size,
        pai_prime) != 0)
    {
        cout<< "Verify_x_prime_pai_prime fail" << endl;
        return 1;
    }

    // do {
    //     pfc->random(*e);
    // } while (*e == isk.x);
    do {
        *e = RandBig(mip, &CURVE_ORDER);
    } while (mr_compare(*e, isk.x) == 0);

    // pfc->random(*s);
    *s = RandBig(mip, &CURVE_ORDER);
#ifdef DEBUG_INFO
    // cout<< "RecvMsg4 e =" << (*e) << endl;
    // cout<< "RecvMsg4 s =" << (*s) << endl;
    printf("RecvMsg4 e =");
    PrintBig(*e);
    printf("RecvMsg4 s =");
    PrintBig(*s);
#endif

    // G1 h0_s = pfc->mult(h[0], *s);
    epoint *h0_s = epoint_init();
    ecurve_mult(*s, h[0], h0_s);

    // Big BIG_ZERO = 0;
    // G1 G1_ZERO = pfc->mult(*g, BIG_ZERO);
    // G1 h_m_pai = G1_ZERO;
    // for(int i=0;i<I_size;i++) {
    //     // cout<< "i is:" << i << " I[i] is :"<< I[i] << " h[I[i] + 1] is :" << h[I[i] + 1].g << " m[I[i]] is: " << m[I[i]]<< endl;
    //     G1 h_m = pfc->mult(h[I[i] + 1], m[I[i]]);
    //     h_m_pai = h_m_pai + h_m;
    // }
    epoint *h_m_pai = epoint_init();
    epoint *h_m = epoint_init();
    for(int i=0;i<I_size;i++) {
        // cout<< "i is:" << i << " I[i] is :"<< I[i] << " h[I[i] + 1] is :" << h[I[i] + 1].g << " m[I[i]] is: " << m[I[i]]<< endl;
        ecurve_mult(m[I[i]], h[I[i] + 1], h_m);
        ecurve_add(h_m, h_m_pai);
    }
    epoint_free(h_m);

    // G1 g1_h0_s = (*g1) + h0_s;
    // G1 B_C = (*B) + (*C);
    // G1 g1_h0_s_B_C = g1_h0_s + B_C;
    // G1 C_L = g1_h0_s_B_C + h_m_pai;

    epoint *g1_h0_s = epoint_init();
    epoint_copy(g1, g1_h0_s);
    ecurve_add(h0_s, g1_h0_s);
    epoint *B_C = epoint_init();
    epoint_copy(B, B_C);
    ecurve_add(C, B_C);
    epoint *g1_h0_s_B_C = epoint_init();
    epoint_copy(g1_h0_s, g1_h0_s_B_C);
    ecurve_add(B_C, g1_h0_s_B_C);
    epoint *C_L = epoint_init();
    epoint_copy(g1_h0_s_B_C, C_L);
    ecurve_add(h_m_pai, C_L);
#ifdef DEBUG_INFO
    // cout<< "RecvMsg4 C_L =" << C_L.g << endl;
    printf("RecvMsg4 C_L =");
    PrintG1(C_L);
#endif
    // Big p = pfc->order();
    // Big e_x = (*e + isk.x) % p;
    big e_x = mirvar(0);
    add(*e, isk.x, e_x);
    divide(e_x, CURVE_ORDER, CURVE_ORDER);
#ifdef DEBUG_INFO
    // cout<< "RecvMsg4 e_x =" << e_x << endl;
    printf("RecvMsg4 e_x =");
    PrintBig(e_x);
#endif
    // Big BIG_ONE = 1; not need
    // Big One_div_e_x = BIG_ONE / e_x; not need
    // Big e_x_inverse = inverse(e_x, p);
    big e_x_inverse = mirvar(0);
    xgcd(e_x, CURVE_ORDER, e_x_inverse, NULL, NULL);

    // (*A) = pfc->mult(C_L, e_x_inverse);
    ecurve_mult(e_x_inverse, C_L, A);
#ifdef DEBUG_INFO
    // cout<< "RecvMsg4 One_div_e_x =" << One_div_e_x << endl; not need
    // cout<< "RecvMsg4 e_x_inverse =" << e_x_inverse << endl;
    // cout<< "RecvMsg4 A =" << A->g << endl;
    printf("RecvMsg4 e_x_inverse =");
    PrintBig(e_x_inverse);
    printf("RecvMsg4 A =");
    PrintG1(A);
#endif
    // Big e_negate = *e;
    // e_negate.negate();
    // G1 A_e_negate = pfc->mult(*A, e_negate);
    // G1 phi = C_L + A_e_negate;
    big e_negate = mirvar(0);
    // subtract(CURVE_ORDER, *e, e_negate);
    negify(*e, e_negate);
    epoint *A_e_negate = epoint_init();
    ecurve_mult(e_negate, A, A_e_negate);
    epoint *phi = epoint_init(); 
    epoint_copy(C_L, phi);
    ecurve_add(A_e_negate, phi);

#ifdef DEBUG_INFO
    // cout<< "RecvMsg4 A_e_negate =" << A_e_negate.g << endl;
    // cout<< "RecvMsg4 phi =" << phi.g << endl;
    printf("RecvMsg4 A_e_negate =");
    PrintG1(A_e_negate);
    printf("RecvMsg4 phi =");
    PrintG1(phi);
#endif
    // Big isk_tilde;
    // pfc->random(isk_tilde);
    big isk_tilde = mirvar(0);
    isk_tilde = RandBig(mip, &CURVE_ORDER);

    // pfc->start_hash();
    // pfc->add_to_hash(*A);
    // pfc->add_to_hash(*e);
    // pfc->add_to_hash(*s);
    // pfc->add_to_hash(phi);
    // pai_tilde->c = pfc->finish_hash_to_group();
    unsigned char hashBuf[1024]; int buf_L=0;
    memset(hashBuf, 0x00, sizeof(hashBuf));
    big X=mirvar(0);
    big Y=mirvar(0);
    epoint_get(A, X, Y);
    buf_L += big_to_bytes(32, X, (char *)hashBuf+buf_L, TRUE);
    buf_L += big_to_bytes(32, Y, (char *)hashBuf+buf_L, TRUE);
    buf_L += big_to_bytes(32, *e, (char *)hashBuf+buf_L, TRUE);
    buf_L += big_to_bytes(32, *s, (char *)hashBuf+buf_L, TRUE);
    epoint_get(phi, X, Y);
    buf_L += big_to_bytes(32, X, (char *)hashBuf+buf_L, TRUE);
    buf_L += big_to_bytes(32, Y, (char *)hashBuf+buf_L, TRUE);
    pai_tilde->c = HashToBig(mip, &CURVE_ORDER, hashBuf, buf_L);

#ifdef DEBUG_INFO
    // cout << "RecvMsg4 pai_tilde->c=" << pai_tilde->c << endl;
    printf("RecvMsg4 pai_tilde->c=");
    PrintBig(pai_tilde->c);
#endif
    // Big c_isk = (pai_tilde->c * isk.x) % p;
    // pai_tilde->isk_bar = (isk_tilde - c_isk) % p;

    // pai_tilde->phi_tilde = pfc->mult(*A, isk_tilde);

    big c_isk = mirvar(0);
    multiply(pai_tilde->c, isk.x, c_isk);
    divide(c_isk, CURVE_ORDER, CURVE_ORDER);
    subtract(isk_tilde, c_isk, pai_tilde->isk_bar);
    divide(pai_tilde->isk_bar, CURVE_ORDER, CURVE_ORDER);
    ecurve_mult(isk_tilde, A, pai_tilde->phi_tilde);
    
#ifdef DEBUG_INFO
    // cout << "RecvMsg4 issue_pai->phi_tilde=" << pai_tilde->phi_tilde.g << endl;
    printf("RecvMsg4 pai_tilde->phi_tilde=");
    PrintG1(pai_tilde->phi_tilde);
#endif
    // pai_tilde->ipk_tilde = pfc->mult(*g, isk_tilde);
    ecurve_mult(isk_tilde, g, pai_tilde->ipk_tilde);
    

    // List_I.A = (*A);
    // List_I.e =(*e);
    epoint_copy(A, List_I.A);
    copy(*e, List_I.e);
    
    mirkill(e_x);
    mirkill(e_x_inverse);
    mirkill(e_negate);
    mirkill(isk_tilde);
    mirkill(X);
    mirkill(Y);
    mirkill(c_isk);

    epoint_free(h0_s);
    epoint_free(h_m_pai);
    epoint_free(g1_h0_s);
    epoint_free(B_C);
    epoint_free(g1_h0_s_B_C);
    epoint_free(C_L);
    epoint_free(A_e_negate);
    epoint_free(phi);

#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Issuer::Join_RecvMsg4 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Issuer::Join_RecvMsg4 Elapsed time: "<< time << " ms" << endl;
#endif

    return 0;
}

int P256_Issuer::Join_SendMsg5(int *H, int H_size, 
    int *I, int I_size,
    epoint *Q,
    big *m, int m_size,
    big *e,
    big *s,
    epoint *A,
    join_hold_pai_tilde_t *pai_tilde)
{
    return 0;
}

int P256_Issuer::BBZKP_step2(epoint *A, 
    big *tau,
    epoint **Psi,
    double &time)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
    // cout<<"Issuer::BBZKP_step2 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    for(int i=0;i<n_credential_show_times;i++) {
        // pfc->random(tau[i]);
        tau[i] = RandBig(mip, &CURVE_ORDER);
    }
    
    for(int i=0;i<n_credential_show_times;i++) {
        // Psi[i] = pfc->mult(*A, tau[i]);
        ecurve_mult(tau[i], A, Psi[i]);
    }
#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Issuer::BBZKP_step2 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Issuer::BBZKP_step2 Elapsed time: "<< time << " ms" << endl;
#endif
    return 0;
}

int P256_Issuer::BBZKP_step4(
        big *tau,
        big *e_hat,
        big *s_hat,
        double &time) 
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
    // cout<<"Issuer::BBZKP_step4 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    // Big p = pfc->order();
    // for(int i=0;i<n_credential_show_times;i++) {
    //     Big e_hat_x = (e_hat[i] * isk.x) % p;
    //     s_hat[i] = (tau[i] - e_hat_x) % p;
    // }
    big e_hat_x = mirvar(0);
    for(int i=0;i<n_credential_show_times;i++) {
        multiply(e_hat[i], isk.x, e_hat_x);
        divide(e_hat_x, CURVE_ORDER, CURVE_ORDER);
        subtract(tau[i], e_hat_x, s_hat[i]);
        divide(s_hat[i], CURVE_ORDER, CURVE_ORDER);
    }
    mirkill(e_hat_x);
#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Issuer::BBZKP_step4 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Issuer::BBZKP_step4 Elapsed time: "<< time << " ms" << endl;
#endif
    return 0;
}