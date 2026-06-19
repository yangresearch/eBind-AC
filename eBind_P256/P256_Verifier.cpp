#include "P256_Verifier.h"


P256_Verifier::P256_Verifier(miracl *m, epoint *g, epoint *g1, epoint **h, big *CURVE_ORDER)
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

    this->CURVE_ORDER = mirvar(0);
    copy(*CURVE_ORDER, this->CURVE_ORDER);
}

P256_Verifier::~P256_Verifier()
{
    epoint_free(g);
    epoint_free(g1);
    mirkill(CURVE_ORDER);
}

int P256_Verifier::Presentation_RecvMsg1(u_char *n_h, int n_h_size, u_char *n_v, int n_v_size, double &time)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
    // cout<<"Verifier::Presentation_RecvMsg1 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif

    if (RAND_bytes(n_v, n_v_size) != 1) {
        printf("Random generation failed!\n");
        return 1;
    }
#ifdef DEBUG_INFO
    printf("n_v is \n");
    BIO_dump_fp(stdout, (const char *)n_v, n_v_size);
#endif
#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Verifier::Presentation_RecvMsg1 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Verifier::Presentation_RecvMsg1 Elapsed time: "<< time << " ms" << endl;
#endif
    return 0;
}


int P256_Verifier::Presentation_SendMsg2(u_char *n_h, int n_h_size, u_char *n_v, int n_v_size)
{
    
    return 0;
}

int P256_Verifier::Presentation_RecvMsg3(epoint *B,  big *H0_B, join_card_pai_t *pai, double &time)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
    // cout<<"Verifier::Presentation_RecvMsg3 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    // pfc->start_hash();
    // pfc->add_to_hash(*B);
    // (*H0_B) = pfc->finish_hash_to_group();
    unsigned char hashBuf[1024]; int L=0;
    memset(hashBuf, 0x00, sizeof(hashBuf));
    big X=mirvar(0);
    big Y=mirvar(0);
    epoint_get(B, X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    (*H0_B) = HashToBig(mip, &CURVE_ORDER, hashBuf, L);

    mirkill(X);
    mirkill(Y);

#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Verifier::Presentation_RecvMsg3 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Verifier::Presentation_RecvMsg3 Elapsed time: "<< time << " ms" << endl;
#endif
    return 0;
}

int P256_Verifier::Presentation_SendMsg4(
        u_char *n_c, int n_c_size,
        u_char *n_v, int n_v_size,
        big *m, int m_size,
        big *H0_B)
{

    return 0;
}

int P256_Verifier::Presentation_verify_x_pai(
        u_char *n_v, int n_v_size,
        epoint *B,
        join_card_pai_t *pai) {
    
    // Big p = pfc->order();

    // Big Big_n_v = from_binary(n_v_size, (char*)n_v) % p;
    big Big_n_v = mirvar(0);
    bytes_to_big(n_v_size, (char*)n_v, Big_n_v);
    divide(Big_n_v, CURVE_ORDER, CURVE_ORDER);

#ifdef DEBUG_INFO
    cout<< "Big_n_v:" << Big_n_v << endl;
    printf("Big_n_v:");
    PrintBig(Big_n_v);
#endif
    // pfc->start_hash();
    // pfc->add_to_hash(Big_n_v);
    // pfc->add_to_hash(*B);
    // Big c = pfc->finish_hash_to_group();
    unsigned char hashBuf[1024]; int L=0;
    memset(hashBuf, 0x00, sizeof(hashBuf));
    big X=mirvar(0);
    big Y=mirvar(0);
    L += big_to_bytes(32, Big_n_v, (char *)hashBuf+L, TRUE);
    epoint_get(B, X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    big c = mirvar(0);
    c = HashToBig(mip, &CURVE_ORDER, hashBuf, L);

    mirkill(X);
    mirkill(Y);

#ifdef DEBUG_INFO
    cout << "c = " << c << endl;
    cout << "pai->c="<< pai->c << endl;
    printf("c = ");
    PrintBig(c);
    printf("pai->c=");
    PrintBig(pai->c);
#endif
    if(mr_compare(pai->c, c) == 0) {
#ifdef DEBUG_INFO
        printf("Presentation verify(x, pai) pai->c == c\n");
#endif
    } else {
        printf("Presentation verify(x, pai) pai->c.c != c\n");
        return 3;
    }

    // Big uid_bar_negate = pai->uid_bar;
    // uid_bar_negate.negate();
    // G1 h1_uid_bar_negate = pfc->mult(h[1], uid_bar_negate);
    // Big r_bar_negate = pai->r_bar;
    // r_bar_negate.negate();
    // G1 h0_r_bar_negate = pfc->mult(h[0], r_bar_negate);
    big uid_bar_negate = mirvar(0);
    negify(pai->uid_bar, uid_bar_negate);
    epoint *h1_uid_bar_negate = epoint_init();
    ecurve_mult(uid_bar_negate, h[1], h1_uid_bar_negate);
    big r_bar_negate = mirvar(0);
    negify(pai->r_bar, r_bar_negate);
    epoint *h0_r_bar_negate = epoint_init();
    ecurve_mult(r_bar_negate, h[0], h0_r_bar_negate);


    // G1 Gamma_tilde_h1_uid_bar_negate = pai->Gamma_tilde + h1_uid_bar_negate;
    // G1 B_c_2 = Gamma_tilde_h1_uid_bar_negate + h0_r_bar_negate;
    epoint *B_c_2 = epoint_init();
    epoint_copy(pai->Gamma_tilde, B_c_2);
    ecurve_add(h1_uid_bar_negate, B_c_2);
    ecurve_add(h0_r_bar_negate, B_c_2);


    // G1 B_c = pfc->mult(*B, c);
    epoint *B_c = epoint_init();
    ecurve_mult(c, B, B_c);
#ifdef DEBUG_INFO
    // cout << "B_c = " << B_c.g << endl;
    // cout << "B_c_2="<< B_c_2.g << endl;
    printf("B_c = ");
    PrintG1(B_c);
    printf("B_c_2 = ");
    PrintG1(B_c_2);

#endif
    if(epoint_comp(B_c, B_c_2)) {
#ifdef DEBUG_INFO
        printf("Presentation verify(x, pai) B_c == B_c_2\n");
#endif
    } else {
        printf("Presentation verify(x, pai) B_c != B_c_2\n");
        return 3;
    }

    mirkill(Big_n_v);
    mirkill(c);
    mirkill(uid_bar_negate);
    mirkill(r_bar_negate);
    epoint_free(h1_uid_bar_negate);
    epoint_free(h0_r_bar_negate);
    epoint_free(B_c_2);
    epoint_free(B_c);

    return 0;
}

int P256_Verifier::Presentation_verify_x_prime_pai_prime(
        u_char *n, int n_size,
        int *V, int V_size,
        int *H, int H_size,
        big *m, int m_size,
        epoint *A_prime_i,
        epoint *A_bar_i,
        epoint *d,
        Presentation_pai_prime_t *pai_prime,
        epoint *B,
        big *s_hat_i,
        big *alpha_i,
        big *e_prime_i,
        ipk_t *ipk)
{
    // Big p = pfc->order();
    /*
    2.1
    */
    // Big s_prime_i = (s_hat_i - alpha_i) % p;
    big s_prime_i =  mirvar(0);
    subtract(*s_hat_i, *alpha_i, s_prime_i);
    divide(s_prime_i, CURVE_ORDER, CURVE_ORDER);

    // G1 A_prime_s_prime = pfc->mult(*A_prime_i, s_prime_i);
    // G1 A_bar_e_prime = pfc->mult(*A_bar_i, e_prime_i);
    epoint *A_prime_s_prime = epoint_init();
    ecurve_mult(s_prime_i, A_prime_i, A_prime_s_prime);
    epoint *A_bar_e_prime = epoint_init();
    ecurve_mult(*e_prime_i, A_bar_i, A_bar_e_prime);

    // G1 phi_i = A_prime_s_prime + A_bar_e_prime;
    epoint *phi_i = epoint_init();
    epoint_copy(A_prime_s_prime, phi_i);
    ecurve_add(A_bar_e_prime, phi_i);


    // pfc->start_hash();
    // pfc->add_to_hash(*A_prime_i);
    // pfc->add_to_hash(*A_bar_i);
    // pfc->add_to_hash(phi_i);
    // Big e_prime_i_2 = pfc->finish_hash_to_group();

    unsigned char hashBuf[1024]; int L=0;
    memset(hashBuf, 0x00, sizeof(hashBuf));
    big X=mirvar(0);
    big Y=mirvar(0);
    epoint_get(A_prime_i, X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    epoint_get(A_bar_i, X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    epoint_get(phi_i, X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    big e_prime_i_2 = mirvar(0);
    e_prime_i_2 = HashToBig(mip, &CURVE_ORDER, hashBuf, L);

#ifdef DEBUG_INFO
    // cout << "e_prime_i = " << e_prime_i << endl;
    // cout << "e_prime_i_2="<< e_prime_i_2 << endl;
    printf("e_prime_i = ");
    PrintBig(*e_prime_i);
    printf("e_prime_i_2 = ");
    PrintBig(e_prime_i_2);
#endif
    if(mr_compare(*e_prime_i, e_prime_i_2) == 0 ) {
#ifdef DEBUG_INFO
        printf("Presentation verify(x', pai') e_prime_i == e_prime_i_2\n");
#endif
    } else {
        printf("Presentation verify(x', pai') e_prime_i != e_prime_i_2\n");
        return 3;
    }

    /*
    2.2
    */
    // Big Big_n = from_binary(n_size, (char*)n) % p;
#ifdef DEBUG_INFO
    // cout<< "Big_n:" << Big_n << endl;
#endif
    // pfc->start_hash();
    // pfc->add_to_hash(Big_n);
    // pfc->add_to_hash(*A_prime_i);
    // pfc->add_to_hash(*A_bar_i);
    // pfc->add_to_hash(*d);
    // Big c = pfc->finish_hash_to_group();
    // unsigned char hashBuf[1024]; int L=0;
    memset(hashBuf, 0x00, sizeof(hashBuf));
    L = 0;
    memcpy(hashBuf+L, n, n_size);
    L += n_size;
    epoint_get(A_prime_i, X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    epoint_get(A_bar_i, X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    epoint_get(d, X, Y);
    L += big_to_bytes(32, X, (char *)hashBuf+L, TRUE);
    L += big_to_bytes(32, Y, (char *)hashBuf+L, TRUE);
    big c = mirvar(0);
    c = HashToBig(mip, &CURVE_ORDER, hashBuf, L);

#ifdef DEBUG_INFO
    // cout << "c = " << c << endl;
    // cout << "(pai_prime->pai_bar).c="<< (pai_prime->pai_bar).c << endl;
    printf("c = ");
    PrintBig(c);
    printf("(pai_prime->pai_bar).c=");
    PrintBig((pai_prime->pai_bar).c);
#endif
    if(mr_compare(c, (pai_prime->pai_bar).c) == 0) {
#ifdef DEBUG_INFO
        printf("Presentation verify(x', pai') c == (pai_prime->pai_bar).c\n");
#endif
    } else {
        printf("Presentation verify(x', pai') c != (pai_prime->pai_bar).c\n");
        return 3;
    }

    // G1 A_prime_i_e_bar = pfc->mult(*A_prime_i, (pai_prime->pai_bar).e_bar);
    // Big r2_bar_negate = (pai_prime->pai_bar).r2_bar;
    // r2_bar_negate.negate();
    // G1 h0_r2_bar_negate = pfc->mult(h[0], r2_bar_negate);
    // G1 verify2_left_tmp = (pai_prime->pai_bar).Gamma_tilde_1 + A_prime_i_e_bar;
    // G1 verify2_left = verify2_left_tmp + h0_r2_bar_negate;
    epoint *A_prime_i_e_bar = epoint_init();
    ecurve_mult((pai_prime->pai_bar).e_bar, A_prime_i, A_prime_i_e_bar);
    big r2_bar_negate = mirvar(0);
    negify((pai_prime->pai_bar).r2_bar, r2_bar_negate);
    epoint *h0_r2_bar_negate = epoint_init();
    ecurve_mult(r2_bar_negate, h[0], h0_r2_bar_negate);
    epoint *verify2_left = epoint_init();
    epoint_copy((pai_prime->pai_bar).Gamma_tilde_1, verify2_left);
    ecurve_add(A_prime_i_e_bar, verify2_left);
    ecurve_add(h0_r2_bar_negate, verify2_left);


    // Big One_negate = 1;
    // One_negate.negate();
    // G1 d_One_negate = pfc->mult(*d, One_negate);
    // G1 A_bar_i_d = (*A_bar_i) + d_One_negate;
    // G1 verify2_right = pfc->mult(A_bar_i_d, c);
    big BIG_ONE = mirvar(1);
    big One_negate = mirvar(0);
    negify(BIG_ONE, One_negate);
    epoint *d_One_negate = epoint_init();
    ecurve_mult(One_negate, d, d_One_negate);
    epoint *A_bar_i_d = epoint_init();
    epoint_copy(A_bar_i, A_bar_i_d);
    ecurve_add(d_One_negate, A_bar_i_d);
    epoint *verify2_right = epoint_init();
    ecurve_mult(c, A_bar_i_d, verify2_right);
#ifdef DEBUG_INFO
    // cout << "verify2_left = " << verify2_left.g << endl;
    // cout << "verify2_right="<< verify2_right.g << endl;
    printf("verify2_left = ");
    PrintG1(verify2_left);
    printf("verify2_right = ");
    PrintG1(verify2_right);
#endif
    if(epoint_comp(verify2_left, verify2_right)) {
#ifdef DEBUG_INFO
        printf("Presentation verify(x', pai') verify2_left == verify2_right\n");
#endif
    } else {
        printf("Presentation verify(x', pai') verify2_left != verify2_right\n");
        return 3;
    }

    // Big BIG_ZERO = 0;
    // G1 G1_ZERO = pfc->mult(*g, BIG_ZERO);
    // G1 d_r3_bar = pfc->mult(*d, (pai_prime->pai_bar).r3_bar);
    // Big s1_bar_negate = (pai_prime->pai_bar).s1_bar;
    // s1_bar_negate.negate();
    // G1 h0_s1_bar_negate = pfc->mult(h[0], s1_bar_negate);
    // Big usk_bar_negate = (pai_prime->pai_bar).usk_bar;
    // usk_bar_negate.negate();
    // G1 w_usk_bar_negate = pfc->mult(ipk->w, usk_bar_negate);
    epoint *d_r3_bar = epoint_init();
    ecurve_mult((pai_prime->pai_bar).r3_bar, d, d_r3_bar);
    big s1_bar_negate = mirvar(0);
    negify((pai_prime->pai_bar).s1_bar, s1_bar_negate);
    epoint *h0_s1_bar_negate = epoint_init();
    ecurve_mult(s1_bar_negate, h[0], h0_s1_bar_negate);
    big usk_bar_negate = mirvar(0);
    negify((pai_prime->pai_bar).usk_bar, usk_bar_negate);
    epoint *w_usk_bar_negate = epoint_init();
    ecurve_mult(usk_bar_negate, ipk->w, w_usk_bar_negate);

    // G1 h_m_bar_negate_pai = G1_ZERO;
    // for(int i=0;i<H_size;i++) {
    //     Big m_bar_negate = (pai_prime->pai_bar).m_bar[i];
    //     m_bar_negate.negate();
    //     G1 h_m_bar_negate = pfc->mult(h[H[i] + 1], m_bar_negate);
    //     h_m_bar_negate_pai = h_m_bar_negate_pai + h_m_bar_negate;
    // }
    epoint *h_m_bar_negate_pai = epoint_init();
    epoint *h_m_bar_negate = epoint_init();
    big m_bar_negate = mirvar(0);
    for(int i=0;i<H_size;i++) {
        negify((pai_prime->pai_bar).m_bar[i], m_bar_negate);
        ecurve_mult(m_bar_negate, h[H[i] + 1], h_m_bar_negate);
        ecurve_add(h_m_bar_negate, h_m_bar_negate_pai);
    }


    // G1 Gamma_tilde_1_d_r3_bar = (pai_prime->pai_bar).Gamma_tilde_2 + d_r3_bar;
    // G1 h0_s1_bar_negate_w_usk_bar_negate = h0_s1_bar_negate + w_usk_bar_negate;
    // G1 verify3_left_tmp = Gamma_tilde_1_d_r3_bar + h0_s1_bar_negate_w_usk_bar_negate;
    // G1 verify3_left = verify3_left_tmp + h_m_bar_negate_pai;
    epoint *verify3_left = epoint_init();
    epoint_copy((pai_prime->pai_bar).Gamma_tilde_2, verify3_left);
    ecurve_add(d_r3_bar, verify3_left);
    ecurve_add(h0_s1_bar_negate, verify3_left);
    ecurve_add(w_usk_bar_negate, verify3_left);
    ecurve_add(h_m_bar_negate_pai, verify3_left);


    // G1 g1_One_negate = pfc->mult(*g1, One_negate);
    // G1 B_One_negate = pfc->mult(*B, One_negate);
    // G1 h_m_negate_pai = G1_ZERO;
    // for(int i=0;i<V_size;i++) {
    //     int index = V[i];
    //     Big m_negate = m[index];
    //     m_negate.negate();
    //     G1 h_m_negate = pfc->mult(h[index + 1], m_negate);
    //     h_m_negate_pai = h_m_negate_pai + h_m_negate;
    // }
    epoint *g1_One_negate = epoint_init();
    ecurve_mult(One_negate, g1, g1_One_negate);
    epoint *B_One_negate = epoint_init();
    ecurve_mult(One_negate, B, B_One_negate);
    epoint *h_m_negate_pai = epoint_init();
    big m_negate = mirvar(0);
    epoint *h_m_negate = epoint_init();
    for(int i=0;i<V_size;i++) {
        int index = V[i];
        negify(m[index], m_negate);
        ecurve_mult(m_negate, h[index + 1], h_m_negate);
        ecurve_add(h_m_negate, h_m_negate_pai);
    }

    // G1 g1_One_negate_B_One_negate = g1_One_negate + B_One_negate;
    // G1 verify3_right_tmp = g1_One_negate_B_One_negate + h_m_negate_pai;
    // G1 verify3_right = pfc->mult(verify3_right_tmp, c);
    epoint *verify3_right_tmp = epoint_init();
    epoint_copy(g1_One_negate, verify3_right_tmp);
    ecurve_add(B_One_negate, verify3_right_tmp);
    ecurve_add(h_m_negate_pai, verify3_right_tmp);
    epoint *verify3_right = epoint_init();
    ecurve_mult(c, verify3_right_tmp, verify3_right);
#ifdef DEBUG_INFO
    // cout << "verify3_left = " << verify3_left.g << endl;
    // cout << "verify3_right="<< verify3_right.g << endl;
    printf("verify3_left = ");
    PrintG1(verify3_left);
    printf("verify3_right = ");
    PrintG1(verify3_right);
#endif
    if(epoint_comp(verify3_left, verify3_right)) {
#ifdef DEBUG_INFO
        printf("Presentation verify(x', pai') verify3_left == verify3_right\n");
#endif
    } else {
        printf("Presentation verify(x', pai') verify3_left != verify3_right\n");
        return 3;
    }
    mirkill(s_prime_i);
    mirkill(X);
    mirkill(Y);
    mirkill(e_prime_i_2);
    mirkill(c);
    mirkill(r2_bar_negate);
    mirkill(BIG_ONE);
    mirkill(One_negate);
    mirkill(s1_bar_negate);
    mirkill(usk_bar_negate);
    mirkill(m_bar_negate);
    mirkill(m_negate);
    epoint_free(A_prime_s_prime);
    epoint_free(A_bar_e_prime);
    epoint_free(phi_i);
    epoint_free(A_prime_i_e_bar);
    epoint_free(h0_r2_bar_negate);
    epoint_free(verify2_left);
    epoint_free(d_One_negate);
    epoint_free(A_bar_i_d);
    epoint_free(verify2_right);
    epoint_free(d_r3_bar);
    epoint_free(h0_s1_bar_negate);
    epoint_free(w_usk_bar_negate);
    epoint_free(h_m_bar_negate_pai);
    epoint_free(h_m_bar_negate);
    epoint_free(verify3_left);
    epoint_free(g1_One_negate);
    epoint_free(B_One_negate);
    epoint_free(h_m_negate_pai);
    epoint_free(h_m_negate);
    epoint_free(verify3_right_tmp);
    epoint_free(verify3_right);

    return 0;
}

int P256_Verifier::Presentation_RecvMsg5(
        u_char *n_h, int n_h_size,
        u_char *n_c, int n_c_size,
        u_char *n_v, int n_v_size,
        int *V, int V_size,
        int *H, int H_size,
        big *m, int m_size,
        epoint *A_prime_i,
        epoint *A_bar_i,
        epoint *d,
        Presentation_pai_prime_t *pai_prime,
        epoint *B,
        join_card_pai_t *pai,
        big *s_hat_i,
        big *alpha_i,
        big *e_prime_i,
        ipk_t *ipk,
        double &time
    )
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    double ms;
    // cout<<"Verifier::Presentation_RecvMsg5 timer start" << endl;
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
    Presentation_verify_x_pai(
        n_v, n_v_size,
        B,
        pai);
    
    Presentation_verify_x_prime_pai_prime(
        n, n_size,
        V, V_size,
        H, H_size,
        m, m_size,
        A_prime_i,
        A_bar_i,
        d,
        pai_prime,
        B,
        s_hat_i,
        alpha_i,
        e_prime_i,
        ipk);

#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Verifier::Presentation_RecvMsg5 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Verifier::Presentation_RecvMsg5 Elapsed time: "<< time << " ms" << endl;
#endif
    return 0;
}