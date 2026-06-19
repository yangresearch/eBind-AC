#include "Verifier.h"


Verifier::Verifier(PFC *p, G1 *g, G1 *g1, G1 *h)
{
    this->pfc = p;
    this->g = g;
    this->g1 = g1;
    this->h = h;
}

Verifier::~Verifier()
{

}

int Verifier::Presentation_RecvMsg1(u_char *n_h, int n_h_size, u_char *n_v, int n_v_size, double &time)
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
    // cout<< "Verifier::Presentation_RecvMsg1 Elapsed time: "<< time << " micro second" << endl;
#endif
    return 0;
}


int Verifier::Presentation_SendMsg2(u_char *n_h, int n_h_size, u_char *n_v, int n_v_size)
{
    
    return 0;
}

int Verifier::Presentation_RecvMsg3(G1 *B,  Big *H0_B, join_card_pai_t *pai, double &time)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
    // cout<<"Verifier::Presentation_RecvMsg3 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    pfc->start_hash();
    pfc->add_to_hash(*B);
    (*H0_B) = pfc->finish_hash_to_group();
#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Verifier::Presentation_RecvMsg3 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Verifier::Presentation_RecvMsg3 Elapsed time: "<< time << " micro second" << endl;
#endif
    return 0;
}

int Verifier::Presentation_SendMsg4(
        u_char *n_c, int n_c_size,
        u_char *n_v, int n_v_size,
        Big *m, int m_size,
        Big *H0_B)
{

    return 0;
}

int Verifier::Presentation_verify_x_pai(
        u_char *n_v, int n_v_size,
        G1 *B,
        join_card_pai_t *pai) {
    
    Big p = pfc->order();

    Big Big_n_v = from_binary(n_v_size, (char*)n_v) % p;
#ifdef DEBUG_INFO
    cout<< "Big_n_v:" << Big_n_v << endl;
#endif
    pfc->start_hash();
    pfc->add_to_hash(Big_n_v);
    pfc->add_to_hash(*B);
    Big c = pfc->finish_hash_to_group();
#ifdef DEBUG_INFO
    cout << "c = " << c << endl;
    cout << "pai->c="<< pai->c << endl;
#endif
    if(pai->c == c) {
        // printf("Presentation verify(x, pai) pai->c == c\n");
    } else {
        printf("Presentation verify(x, pai) pai->c.c != c\n");
        return 3;
    }

    Big uid_bar_negate = pai->uid_bar;
    uid_bar_negate.negate();
    G1 h1_uid_bar_negate = pfc->mult(h[1], uid_bar_negate);
    Big r_bar_negate = pai->r_bar;
    r_bar_negate.negate();
    G1 h0_r_bar_negate = pfc->mult(h[0], r_bar_negate);

    G1 Gamma_tilde_h1_uid_bar_negate = pai->Gamma_tilde + h1_uid_bar_negate;
    G1 B_c_2 = Gamma_tilde_h1_uid_bar_negate + h0_r_bar_negate;

    G1 B_c = pfc->mult(*B, c);
#ifdef DEBUG_INFO
    cout << "B_c = " << B_c.g << endl;
    cout << "B_c_2="<< B_c_2.g << endl;
#endif
    if(B_c == B_c_2) {
        // printf("Presentation verify(x, pai) B_c == B_c_2\n");
    } else {
        printf("Presentation verify(x, pai) B_c != B_c_2\n");
        return 3;
    }

    return 0;
}

int Verifier::Presentation_verify_x_prime_pai_prime(
        u_char *n, int n_size,
        int *V, int V_size,
        int *H, int H_size,
        Big *m, int m_size,
        G1 *A_prime_i,
        G1 *A_bar_i,
        G1 *d,
        Presentation_pai_prime_t *pai_prime,
        G1 *B,
        Big s_hat_i,
        Big alpha_i,
        Big e_prime_i,
        ipk_t *ipk)
{
    Big p = pfc->order();
    /*
    2.1
    */
    Big s_prime_i = (s_hat_i - alpha_i) % p;

    G1 A_prime_s_prime = pfc->mult(*A_prime_i, s_prime_i);
    G1 A_bar_e_prime = pfc->mult(*A_bar_i, e_prime_i);

    G1 phi_i = A_prime_s_prime + A_bar_e_prime;

    pfc->start_hash();
    pfc->add_to_hash(*A_prime_i);
    pfc->add_to_hash(*A_bar_i);
    pfc->add_to_hash(phi_i);
    Big e_prime_i_2 = pfc->finish_hash_to_group();
#ifdef DEBUG_INFO
    cout << "e_prime_i = " << e_prime_i << endl;
    cout << "e_prime_i_2="<< e_prime_i_2 << endl;
#endif
    if(e_prime_i == e_prime_i_2) {
        // printf("Presentation verify(x', pai') e_prime_i == e_prime_i_2\n");
    } else {
        printf("Presentation verify(x', pai') e_prime_i != e_prime_i_2\n");
        return 3;
    }

    /*
    2.2
    */
    Big Big_n = from_binary(n_size, (char*)n) % p;
    // Big Big_n = from_binary(n_size, (char*)n);
#ifdef DEBUG_INFO
    cout<< "Big_n:" << Big_n << endl;
#endif
    pfc->start_hash();
    pfc->add_to_hash(Big_n);
    pfc->add_to_hash(*A_prime_i);
    pfc->add_to_hash(*A_bar_i);
    pfc->add_to_hash(*d);
    Big c = pfc->finish_hash_to_group();
#ifdef DEBUG_INFO
    cout << "c = " << c << endl;
    cout << "(pai_prime->pai_bar).c="<< (pai_prime->pai_bar).c << endl;
#endif
    if(c == (pai_prime->pai_bar).c) {
        // printf("Presentation verify(x', pai') c == (pai_prime->pai_bar).c\n");
    } else {
        printf("Presentation verify(x', pai') c != (pai_prime->pai_bar).c\n");
        return 3;
    }

    G1 A_prime_i_e_bar = pfc->mult(*A_prime_i, (pai_prime->pai_bar).e_bar);
    Big r2_bar_negate = (pai_prime->pai_bar).r2_bar;
    r2_bar_negate.negate();
    G1 h0_r2_bar_negate = pfc->mult(h[0], r2_bar_negate);
    G1 verify2_left_tmp = (pai_prime->pai_bar).Gamma_tilde_1 + A_prime_i_e_bar;
    G1 verify2_left = verify2_left_tmp + h0_r2_bar_negate;

    Big One_negate = 1;
    One_negate.negate();
    G1 d_One_negate = pfc->mult(*d, One_negate);
    G1 A_bar_i_d = (*A_bar_i) + d_One_negate;
    G1 verify2_right = pfc->mult(A_bar_i_d, c);
#ifdef DEBUG_INFO
    cout << "verify2_left = " << verify2_left.g << endl;
    cout << "verify2_right="<< verify2_right.g << endl;
#endif
    if(verify2_left == verify2_right) {
        // printf("Presentation verify(x', pai') verify2_left == verify2_right\n");
    } else {
        printf("Presentation verify(x', pai') verify2_left != verify2_right\n");
        return 3;
    }

    Big BIG_ZERO = 0;
    G1 G1_ZERO = pfc->mult(*g, BIG_ZERO);
    G1 d_r3_bar = pfc->mult(*d, (pai_prime->pai_bar).r3_bar);
    Big s1_bar_negate = (pai_prime->pai_bar).s1_bar;
    s1_bar_negate.negate();
    G1 h0_s1_bar_negate = pfc->mult(h[0], s1_bar_negate);
    Big usk_bar_negate = (pai_prime->pai_bar).usk_bar;
    usk_bar_negate.negate();
    G1 w_usk_bar_negate = pfc->mult(ipk->w, usk_bar_negate);
    G1 h_m_bar_negate_pai = G1_ZERO;
    for(int i=0;i<H_size;i++) {
        Big m_bar_negate = (pai_prime->pai_bar).m_bar[i];
        m_bar_negate.negate();
        G1 h_m_bar_negate = pfc->mult(h[H[i] + 1], m_bar_negate);
        h_m_bar_negate_pai = h_m_bar_negate_pai + h_m_bar_negate;
    }
    G1 Gamma_tilde_1_d_r3_bar = (pai_prime->pai_bar).Gamma_tilde_2 + d_r3_bar;
    G1 h0_s1_bar_negate_w_usk_bar_negate = h0_s1_bar_negate + w_usk_bar_negate;
    G1 verify3_left_tmp = Gamma_tilde_1_d_r3_bar + h0_s1_bar_negate_w_usk_bar_negate;
    G1 verify3_left = verify3_left_tmp + h_m_bar_negate_pai;

    G1 g1_One_negate = pfc->mult(*g1, One_negate);
    G1 B_One_negate = pfc->mult(*B, One_negate);
    G1 h_m_negate_pai = G1_ZERO;
    for(int i=0;i<V_size;i++) {
        int index = V[i];
        Big m_negate = m[index];
        m_negate.negate();
        G1 h_m_negate = pfc->mult(h[index + 1], m_negate);
        h_m_negate_pai = h_m_negate_pai + h_m_negate;
    }
    G1 g1_One_negate_B_One_negate = g1_One_negate + B_One_negate;
    G1 verify3_right_tmp = g1_One_negate_B_One_negate + h_m_negate_pai;
    G1 verify3_right = pfc->mult(verify3_right_tmp, c);
#ifdef DEBUG_INFO
    cout << "verify3_left = " << verify3_left.g << endl;
    cout << "verify3_right="<< verify3_right.g << endl;
#endif
    if(verify3_left == verify3_right) {
        // printf("Presentation verify(x', pai') verify3_left == verify3_right\n");
    } else {
        printf("Presentation verify(x', pai') verify3_left != verify3_right\n");
        return 3;
    }

    return 0;
}

int Verifier::Presentation_RecvMsg5(
        u_char *n_h, int n_h_size,
        u_char *n_c, int n_c_size,
        u_char *n_v, int n_v_size,
        int *V, int V_size,
        int *H, int H_size,
        Big *m, int m_size,
        G1 *A_prime_i,
        G1 *A_bar_i,
        G1 *d,
        Presentation_pai_prime_t *pai_prime,
        G1 *B,
        join_card_pai_t *pai,
        Big s_hat_i,
        Big alpha_i,
        Big e_prime_i,
        ipk_t *ipk, double &time
    )
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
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
    // cout<< "Verifier::Presentation_RecvMsg5 Elapsed time: "<< time << " micro second" << endl;
#endif
    return 0;
}