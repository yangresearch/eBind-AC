#include "Issuer.h"

Issuer::Issuer()
{
}

Issuer::Issuer(PFC *p, G1 *g1, G2 *g2, G1 *h )
{
    this->pfc = p;
    this->g1 = g1;
    this->g2 = g2;
    this->h = h;
}

Issuer::~Issuer()
{

}

int Issuer::IKeyGen()
{
    pfc->random(isk.x);
    ipk.w = pfc->mult(*g2, isk.x);
#ifdef DEBUG_INFO
    cout<< "isk is :" << endl;
    cout<< "\tx = " << isk.x << endl;

    cout<< "ipk is :" << endl;
    cout<< "\tw = " << ipk.w.g << endl;
#endif
    return 0;
}

int Issuer::getIpk(ipk_t *ipk)
{
    ipk->w = this->ipk.w;
    return 0;
}


int Issuer::IInit(Big *uid, Big *K, G1 *Q)
{
    pfc->random(*uid);
    pfc->start_hash();
    pfc->add_to_hash(*uid);
    Big S=pow((Big)2,pfc->S);
    (*K) = pfc->finish_hash_to_group() % S;
    
    char key[1024];
    int len = to_binary(*K, sizeof(key), key);
    (*Q) = pfc->mult(h[1], *uid);
#ifdef DEBUG_INFO
    cout << "K is: " << *K << endl;
    printf("key:");
    printf("key[%d] is:\n", len);
    BIO_dump_fp(stdout, (const char *)key, len);
    cout<< "Q is:" << Q->g << endl;
#endif
    return 0;
}

int Issuer::Join_SendMsg1(u_char *n_I, int n_I_size)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    double ms;
    cout<<"Issuer::Join_SendMsg1 timer start" << endl;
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
    cout<<"Issuer::Join_SendMsg1 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    ms = elapsedTime / (double)1000000;
    cout<< "Issuer::Join_SendMsg1 Elapsed time: "<< ms << " micro second" << endl;
#endif
    return 0;
}

int Issuer::Join_RecvMsg2(u_char *n_c, int n_c_size,
    G1 *B, 
    join_card_pai_t *pai)
{
    return 0;
}

int Issuer::Join_SendMsg3(u_char *n_c, int n_c_size,
    G1 *B, 
    join_card_pai_t *pai)
{
    return 0;
}

int Issuer::Verify_x_pai(
    u_char *n_I, int n_I_size,
    G1 *B, 
    join_card_pai_t *pai)
{
/*
    verify(x, pai)
    */
    Big p = pfc->order();

    Big Big_n_I = from_binary(n_I_size, (char*)n_I) % p;
#ifdef DEBUG_INFO
    cout<< "Big_n_I:" << Big_n_I << endl;
#endif
    pfc->start_hash();
    pfc->add_to_hash(Big_n_I);
    pfc->add_to_hash(*B);
    Big c = pfc->finish_hash_to_group();
#ifdef DEBUG_INFO
    cout << "c=" << c << endl;
#endif
    if(c == pai->c) {
        // printf("join Verify(x, pai) c == H0(n_I, B)\n");
    } else {
        printf("join Verify(x, pai) c != H0(n_I, B)\n");
        return 2;
    }

    Big uid_bar_negate = pai->uid_bar;
    uid_bar_negate.negate();
    G1 h1_uid_bar_negate = pfc->mult(h[1], uid_bar_negate);

    Big r_bar_negate = pai->r_bar;
    r_bar_negate.negate();
    G1 h0_r_bar_negate = pfc->mult(h[0], r_bar_negate);

    G1 B_c_2 = pai->Gamma_tilde + h1_uid_bar_negate;
    B_c_2 = B_c_2 + h0_r_bar_negate;
    G1 B_c = pfc->mult(*B, pai->c);
#ifdef DEBUG_INFO
    cout<<"B_c_2 is:" << B_c_2.g << endl;
    cout<<"B_c is:" << B_c.g << endl;
#endif
    if(B_c_2 == B_c) {
        // printf("join Verify(x, pai) B_c_2 == B_c\n");
    } else {
        printf("join Verify(x, pai) B_c_2 != B_c\n");
        return 2;
    }
    return 0;
}

int Issuer::Verify_x_prime_pai_prime(G1 *C,
    int *H, int H_size, 
    int *I, int I_size,
    u_char *n_I, int n_I_size,
    G1 *B, 
    G1 *Q,
    Big *m, int m_size,
    join_holder_pai_prime_t *pai_prime)
{
    /*
    verify(x_prime, pai_prime)
    */
    Big p = pfc->order();

    Big Big_n_I = from_binary(n_I_size, (char*)n_I) % p;
#ifdef DEBUG_INFO
    cout<< "Big_n_I:" << Big_n_I << endl;
#endif
    pfc->start_hash();
    pfc->add_to_hash(Big_n_I);
    pfc->add_to_hash(*C);
    for(int i=0;i<H_size;i++) {
        Big big_tmp = H[i];
        pfc->add_to_hash(big_tmp);
    }
    Big c = pfc->finish_hash_to_group();
#ifdef DEBUG_INFO
    cout << "c=" << c << endl;
#endif
    if(c == pai_prime->c) {
        // printf("join Verify(x', pai') c == H0(n_I, C, H)\n");
    } else {
        printf("join Verify(x', pai') c != H0(n_I, C, H)\n");
        return 3;
    }

    Big s_bar_prime_negate = pai_prime->s_bar_prime;
    s_bar_prime_negate.negate();
    G1 h0_s_bar_prime_negate = pfc->mult(h[0], s_bar_prime_negate);
#ifdef DEBUG_INFO
    cout << "h0_s_bar_prime_negate is:" << h0_s_bar_prime_negate.g << endl;
#endif
    Big BIG_ZERO = 0;
    G1 G1_ZERO = pfc->mult(*g1, BIG_ZERO);
    G1 h_m_bar_negate_pai = G1_ZERO;
    for(int i=0;i<H_size;i++) {
        Big m_bar_negate = pai_prime->m_bar[i];
        m_bar_negate.negate();
        G1 h_m_bar_negate = pfc->mult(h[H[i]+1], m_bar_negate);
        h_m_bar_negate_pai = h_m_bar_negate_pai + h_m_bar_negate;
    }
#ifdef DEBUG_INFO
    cout << "h_m_bar_negate_pai is:" << h_m_bar_negate_pai.g << endl;
    cout << "pai_prime->Gamma_tilde is:" << pai_prime->Gamma_tilde.g << endl;
#endif
    G1 C_c_tmp1 = pai_prime->Gamma_tilde + h0_s_bar_prime_negate;
    G1 C_c_tmp = C_c_tmp1 + h_m_bar_negate_pai;
#ifdef DEBUG_INFO
    cout<< "C_c_tmp is:" << C_c_tmp.g << endl;
    cout<< "C is:" << C->g << endl;
#endif
    G1 C_c = pfc->mult(*C, pai_prime->c);
#ifdef DEBUG_INFO
    cout<< "C_c is:" << C_c.g << endl;
#endif
    if(C_c_tmp == C_c) {
        // printf("join Verify(x', pai') C_c_tmp == C_c\n");
    } else {
        printf("join Verify(x', pai') C_c_tmp != C_c\n");
        return 3;
    }

    return 0;
}

int Issuer::Join_RecvMsg4(G1 *C,
    int *H, int H_size, 
    int *I, int I_size,
    u_char *n_I, int n_I_size,
    G1 *B, 
    G1 *Q,
    Big *m, int m_size,
    join_card_pai_t *pai,
    join_holder_pai_prime_t *pai_prime,
    Big *e,
    Big *s,
    G1 *A)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    double ms;
    cout<<"Issuer::Join_RecvMsg4 timer start" << endl;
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

    if(Verify_x_pai(n_I, n_I_size, B, pai) != 0)
    {
        cout<< "Verify_x_pai fail" << endl;
        return 1;
    }

    if(Verify_x_prime_pai_prime(C,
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

    do {
        pfc->random(*e);
    } while (*e == isk.x);

    pfc->random(*s);
#ifdef DEBUG_INFO
    cout<< "RecvMsg4 e =" << (*e) << endl;
    cout<< "RecvMsg4 s =" << (*s) << endl;
#endif

    G1 h0_s = pfc->mult(h[0], *s);

    Big BIG_ZERO = 0;
    G1 G1_ZERO = pfc->mult(*g1, BIG_ZERO);

    G1 h_m_pai = G1_ZERO;
    for(int i=0;i<I_size;i++) {
        // cout<< "i is:" << i << " I[i] is :"<< I[i] << " h[I[i] + 1] is :" << h[I[i] + 1].g << " m[I[i]] is: " << m[I[i]]<< endl;
        G1 h_m = pfc->mult(h[I[i] + 1], m[I[i]]);
        h_m_pai = h_m_pai + h_m;
    }
    G1 g1_h0_s = (*g1) + h0_s;
    G1 B_C = (*B) + (*C);
    G1 g1_h0_s_B_C = g1_h0_s + B_C;
    G1 C_L = g1_h0_s_B_C + h_m_pai;
#ifdef DEBUG_INFO
    cout<< "RecvMsg4 C_L =" << C_L.g << endl;
#endif
    Big p = pfc->order();
    Big e_x = (*e + isk.x) % p;
#ifdef DEBUG_INFO
    cout<< "RecvMsg4 e_x =" << e_x << endl;
#endif
    Big e_x_inverse = inverse(e_x, p);
#ifdef DEBUG_INFO
    cout<< "RecvMsg4 e_x_inverse =" << e_x_inverse << endl;
#endif
    (*A) = pfc->mult(C_L, e_x_inverse);
#ifdef DEBUG_INFO
    cout<< "RecvMsg4 A =" << A->g << endl;
#endif

#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    cout<<"Issuer::Join_RecvMsg4 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    ms = elapsedTime / (double)1000000;
    cout<< "Issuer::Join_RecvMsg4 Elapsed time: "<< ms << " micro second" << endl;
#endif
    return 0;
}

int Issuer::Join_SendMsg5(int *H, int H_size, 
    int *I, int I_size,
    G1 *Q,
    Big *m, int m_size,
    Big *e,
    Big *s,
    G1 *A)
{
    return 0;
}

int Issuer::BBZKP_step2(G1 *A, 
    Big *tau,
    G1 *Psi)
{
    
    for(int i=0;i<n_credential_show_times;i++) {
        pfc->random(tau[i]);
    }
    
    for(int i=0;i<n_credential_show_times;i++) {
        Psi[i] = pfc->mult(*A, tau[i]);
    }

    return 0;
}

int Issuer::BBZKP_step4(
        Big *tau,
        Big *e_hat,
        Big *s_hat) 
{
    Big p = pfc->order();
    for(int i=0;i<n_credential_show_times;i++) {
        Big e_hat_x = (e_hat[i] * isk.x) % p;
        s_hat[i] = (tau[i] - e_hat_x) % p;
    }
    return 0;
}