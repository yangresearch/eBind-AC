#include "Holder.h"
#include <cstdlib>
#include <ctime>

Holder::Holder(PFC *p, G1 *g, G1 *g1, G1 *h, Big uid, Big K, G1 *Q)
{
    this->pfc = p;
    this->g = g;
    this->g1 = g1;
    this->h = h;
    this->uid = uid;
    this->K = K;
    this->Q = Q;
}

Holder::~Holder()
{

}

int Holder::UKeyGen()
{    
    pfc->random(usk.z);
    upk.Z = pfc->mult(*g, usk.z);

#ifdef DEBUG_INFO
    cout << "usk.z:" << usk.z << endl;
    cout << "upk.Z:" << upk.Z.g << endl;
#endif
    return 0;
}

int Holder::getUpk(upk_t *upk)
{
    upk->Z = this->upk.Z;
    return 0;
}

int Holder::Join_RecvMsg3(u_char *n_I, int n_I_size, 
    u_char *n_c, int n_c_size,
    join_card_pai_t *pai,
    ipk_t *ipk,
    Big *m, int m_size,
    int *H, int H_size,
    G1 *C,
    join_hold_pai_prime_t *pai_prime, double &time)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
    // cout<<"Holder::Join_RecvMsg3 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    Big p = pfc->order();
    pfc->random(s_prime);

    G1 h0_s_prime = pfc->mult(h[0], s_prime);
    G1 w_usk = pfc->mult(ipk->w, usk.z);

    Big BIG_ZERO = 0;
    G1 G1_ZERO = pfc->mult(*g, BIG_ZERO);
    G1 h_m_pai = G1_ZERO;
    for(int i=0;i<H_size;i++) {
        // G1 h_m = pfc->mult(h[I_attributes + 2 + i], m[H[i]]);
#ifdef DEBUG_INFO
        cout<< "i is:" << i << " H[i] is :"<< H[i] << " h[H[i] + 1] is :" << h[H[i] + 1].g << " m[H[i]] is: " << m[H[i]]<< endl;
#endif
        G1 h_m = pfc->mult(h[H[i] + 1], m[H[i]]);
        h_m_pai = h_m_pai + h_m;
    }

    (*C) = h0_s_prime + w_usk;
#ifdef DEBUG_INFO
    cout << "h0_s_prime + w_usk is " << C->g << endl;
    cout << "h_m_pai " << h_m_pai.g << endl;
#endif
    (*C) = (*C) + h_m_pai;
#ifdef DEBUG_INFO
    cout << "C is " << C->g << endl;
#endif
    uint8_t ciphertext[128] = {0};
    uint8_t tag[128] = {0};
    unsigned char key[16];
    to_binary(this->K, 16, (char*)key);
    PRF(n_c, n_c_size, key, ciphertext, tag);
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
    r = from_binary(16, (char*)ciphertext) % p;
#ifdef DEBUG_INFO
    cout<< "r:" << r << endl;
#endif
    G1 h0_r = pfc->mult(h[0], r);
    G1 B = h0_r + (*Q);

    /*
    strt pai_prime
    */

    Big usk_tilde;
    Big r_tilde;
    Big s_tilde_prime;
    Big m_tilde[H_size];
    pfc->random(usk_tilde);
    pfc->random(r_tilde);
    pfc->random(s_tilde_prime);
    for(int i=0;i<H_size;i++) 
    {
        pfc->random(m_tilde[i]);
    }
    
    Big Big_n_I = from_binary(n_I_size, (char*)n_I) % p;
#ifdef DEBUG_INFO
    cout<< "Big_n_I:" << Big_n_I << endl;
#endif
    pfc->start_hash();
    pfc->add_to_hash(Big_n_I);
    pfc->add_to_hash(upk.Z);
    pfc->add_to_hash(*C);
    for(int i=0;i<H_size;i++) {
        Big big_tmp = H[i];
        pfc->add_to_hash(big_tmp);
    }
    pai_prime->c = pfc->finish_hash_to_group();
    G1 C_c = pfc->mult(*C, pai_prime->c);
#ifdef DEBUG_INFO
    cout << "pai_prime->c:" << pai_prime->c << endl;
    cout << "C_c:" << C_c.g << endl;
#endif
    Big c_usk = (pai_prime->c * usk.z ) % p;
    pai_prime->usk_bar = (usk_tilde - c_usk) % p;

    Big c_r = (pai_prime->c * r) % p;
    pai_prime->r_bar = (r_tilde - c_r) % p;

    Big c_s_prime = (pai_prime->c * s_prime) % p;
    pai_prime->s_bar_prime = (s_tilde_prime - c_s_prime) % p;

    for(int i=0;i<H_size;i++) 
    {
        Big c_m = ( pai_prime->c * m[H[i]]) % p;
        pai_prime->m_bar[i] = (m_tilde[i] - c_m) % p;
    }
    pai_prime->upk_tilde = pfc->mult(*g, usk_tilde);

    pai_prime->Gamma_tilde_1 = pfc->mult(h[0], r_tilde);

    G1 h0_s_tilde_prime = pfc->mult(h[0], s_tilde_prime);
    G1 w_usk_tilde = pfc->mult(ipk->w, usk_tilde);

    G1 h_m_tiler_pai = G1_ZERO;
    for(int i=0;i<H_size;i++) {
        G1 h_m_tilde = pfc->mult(h[H[i] + 1], m_tilde[i]);
        h_m_tiler_pai = h_m_tiler_pai + h_m_tilde;
    }

    pai_prime->Gamma_tilde_2 =  h0_s_tilde_prime + w_usk_tilde;
    pai_prime->Gamma_tilde_2 = pai_prime->Gamma_tilde_2 + h_m_tiler_pai;
#ifdef DEBUG_INFO
    cout << "pai_prime->Gamma_tilde_2 is:" << pai_prime->Gamma_tilde_2.g << endl;
#endif

#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Holder::Join_RecvMsg3 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Holder::Join_RecvMsg3 Elapsed time: "<< time << " micro second" << endl;
#endif
    

    return 0;
}

int Holder::Join_SendMsg4(upk_t *upk, G1 *C,
    int *H, int H_size, 
    join_hold_pai_prime_t *pai_prime)
{
    return 0;
}

int Holder::Join_RecvMsg5(int *H, int H_size, 
    int *I, int I_size,
    G1 *Q,
    ipk_t *ipk,
    Big *m, int m_size,
    Big *e,
    Big *s,
    G1 *A,
    join_hold_pai_tilde_t *pai_tilde,
    G1 *phi, G1 *C, double &time)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
    // cout<<"Holder::Join_RecvMsg5 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    Big p = pfc->order();
    Big s_s_prime = ((*s) + s_prime) % p;
    Big s_bar = (s_s_prime + r) % p;
    G1 h0_s_bar = pfc->mult(h[0], s_bar);
    G1 w_usk = pfc->mult(ipk->w, usk.z);

    Big BIG_ZERO = 0;
    G1 G1_ZERO = pfc->mult(*g, BIG_ZERO);

    G1 h_m_pai = G1_ZERO;
    for(int i=0;i<H_size;i++) {
        // cout<< "i is:" << i << " H[i] is :"<< H[i] << " h[H[i] + 1] is :" << h[H[i] + 1].g << " m[H[i]] is: " << m[H[i]]<< endl;
        G1 h_m = pfc->mult(h[H[i] + 1], m[H[i]]);
        h_m_pai = h_m_pai + h_m;
    }
    for(int i=0;i<I_size;i++) {
        // cout<< "i is:" << i << " I[i] is :"<< I[i] << " h[I[i] + 1] is :" << h[I[i] + 1].g << " m[I[i]] is: " << m[I[i]]<< endl;
        G1 h_m = pfc->mult(h[I[i] + 1], m[I[i]]);
        h_m_pai = h_m_pai + h_m;
    }

    G1 g1_h0_s_bar = (*g1) + h0_s_bar;
    G1 Q_w_usk = (*Q) + w_usk;
    G1 g1_h0_s_bar_Q_w_usk = g1_h0_s_bar + Q_w_usk;
    G1 C_L = g1_h0_s_bar_Q_w_usk + h_m_pai;
#ifdef DEBUG_INFO
    cout<< "RecvMsg5 C_L is:" << C_L.g << endl;
#endif
    Big e_negate = (*e);
    e_negate.negate();
    G1 A_e_negate = pfc->mult(*A, e_negate);
    (*phi) = C_L + A_e_negate;
#ifdef DEBUG_INFO
    cout<< "RecvMsg5 phi is:" << phi->g << endl;
#endif
    pfc->start_hash();
    pfc->add_to_hash(*A);
    pfc->add_to_hash(*e);
    pfc->add_to_hash(*s);
    pfc->add_to_hash(*phi);
    Big c = pfc->finish_hash_to_group();
#ifdef DEBUG_INFO
    cout << "c=" << c << endl;

    cout<< "pai_tilde->c is:" << pai_tilde->c << endl;
#endif
    if(c == pai_tilde->c) {
        // printf("join recv msg5 c == pai_tilde->c\n");
    } else {
        printf("join recv msg5 c != pai_tilde->c\n");
        return 3;
    }

    G1 A_isk_bar = pfc->mult((*A), pai_tilde->isk_bar);
    G1 phi_c = pfc->mult(*phi, c);
    G1 phi_tilde = A_isk_bar + phi_c;
#ifdef DEBUG_INFO
    cout<< "pai_tilde->phi_tilde is:" << pai_tilde->phi_tilde.g << endl;
    cout<< "phi_tilde is:" << phi_tilde.g << endl;
#endif
    if(phi_tilde == pai_tilde->phi_tilde) {
        // printf("join recv msg5 phi_tilde == pai_tilde->phi_tilden\n");
    } else {
        printf("join recv msg5 phi_tilde != pai_tilde->phi_tilde\n");
        return 3;
    }

    G1 g_isk_bar = pfc->mult(*g, pai_tilde->isk_bar);
    G1 ipk_c = pfc->mult(ipk->w, c);
    G1 ipk_tilde = g_isk_bar + ipk_c;
#ifdef DEBUG_INFO
    cout<< "pai_tilde->ipk_tilde is:" << pai_tilde->ipk_tilde.g << endl;
    cout<< "ipk_tilde is:" << ipk_tilde.g << endl;
#endif
    if(ipk_tilde == pai_tilde->ipk_tilde) {
        // printf("join recv msg5 ipk_tilde == pai_tilde->ipk_tilde\n");
    } else {
        printf("join recv msg5 ipk_tilde != pai_tilde->ipk_tilde\n");
        return 3;
    }

    List_H.C = (*C);
    List_H.Q = (*Q);
    List_H.K = K;
    List_H.C_L = C_L;
    List_H.phi = (*phi);
    List_H.segma.A = (*A);
    List_H.segma.e = (*e);
    List_H.segma.s_bar = s_bar;
#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Holder::Join_RecvMsg5 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Holder::Join_RecvMsg5 Elapsed time: "<< time << " micro second" << endl;
#endif
    return 0;
}

int Holder::BBZKP_step1(G1 *A, G1 *phi, 
    Big *eta,
    G1 *A_prime, 
    G1 *A_bar, 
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
    for(int i=0;i<n_credential_show_times;i++) {
        pfc->random(eta[i]);
    }
    
    for(int i=0;i<n_credential_show_times;i++) {
        A_prime[i] = pfc->mult(*A, eta[i]);
        A_bar[i] = pfc->mult(*phi, eta[i]);
    }
#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Holder::BBZKP_step1 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Holder::BBZKP_step1 Elapsed time: "<< time << " micro second" << endl;
#endif
    return 0;
}

int Holder::BBZKP_step3(
        Big *alpha,
        Big *beta,
        Big *eta,
        G1 *A_prime, 
        G1 *A_bar,
        G1 *Psi,
        Big *e_prime,
        Big *e_hat, 
        double &time)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
    // cout<<"Holder::BBZKP_step3 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    for(int i=0;i<n_credential_show_times;i++) {
        pfc->random(alpha[i]);
        pfc->random(beta[i]);
    }

    G1 Psi_tilde[n_credential_show_times];
    for(int i=0;i<n_credential_show_times;i++) {
        G1 Psi_eta = pfc->mult(Psi[i], eta[i]);

        Big alpha_negate = alpha[i];
        alpha_negate.negate();
        G1 A_prime_alpha_negate = pfc->mult(A_prime[i], alpha_negate);

        Big beta_negate = beta[i];
        beta_negate.negate();
        G1 A_bar_beta_negate = pfc->mult(A_bar[i], beta_negate);

        G1 tmp = Psi_eta + A_prime_alpha_negate;
        Psi_tilde[i] = tmp + A_bar_beta_negate;
    }
    Big p = pfc->order();
    for(int i=0;i<n_credential_show_times;i++) {
        pfc->start_hash();
        pfc->add_to_hash(A_prime[i]);
        pfc->add_to_hash(A_bar[i]);
        pfc->add_to_hash(Psi_tilde[i]);
        e_prime[i] = pfc->finish_hash_to_group();

        e_hat[i] = (e_prime[i] + beta[i]) % p;
    }
#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Holder::BBZKP_step3 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Holder::BBZKP_step3 Elapsed time: "<< time << " micro second" << endl;
#endif
    return 0;
}

int Holder::BBZKP_step5(
        Big *s_prime,
        Big *s_hat,
        Big *alpha,
        G1 *A_prime, 
        G1 *A_bar,
        Big *e_prime,
        Big *eta, 
        double &time)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    // double ms;
    // cout<<"Holder::BBZKP_step5 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    Big p = pfc->order();
    G1 Psi_bar[n_credential_show_times];
    for(int i=0;i<n_credential_show_times;i++) {
        s_prime[i] = s_hat[i] - alpha[i];
        G1 A_prime_s_prime = pfc->mult(A_prime[i], s_prime[i]);
        G1 A_bar_e_prime = pfc->mult(A_bar[i], e_prime[i]);
        Psi_bar[i] = A_prime_s_prime + A_bar_e_prime;
        pfc->start_hash();
        pfc->add_to_hash(A_prime[i]);
        pfc->add_to_hash(A_bar[i]);
        pfc->add_to_hash(Psi_bar[i]);
        Big e_prime_2 = pfc->finish_hash_to_group();
    #ifdef DEBUG_INFO
        cout << "e_prime_2 = " << e_prime_2 << endl;
        cout << "e_prime[ " << i << "]=" << e_prime[i] << endl;
    #endif
        if(e_prime_2 == e_prime[i]) {
            // printf("BBZKP_step5 e_prime_2 == e_prime[%d]\n", i);
        } else {
            printf("BBZKP_step5 e_prime_2 != e_prime[%d]\n", i);
            return 3;
        }
    }
    for(int i=0;i<n_credential_show_times;i++) {
        List_BBZKP.A_prime[i] = A_prime[i];
        List_BBZKP.A_bar[i] = A_bar[i];
        List_BBZKP.eta[i] = eta[i];
        (List_BBZKP.pai[i]).e_prime = e_prime[i];
        (List_BBZKP.pai[i]).s_prime = s_prime[i];
    }
#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Holder::BBZKP_step5 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Holder::BBZKP_step5 Elapsed time: "<< time << " micro second" << endl;
#endif
    return 0;
}

int Holder::Presentation_SendMsg1(u_char *n_h, int n_h_size, double &time)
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
    // cout<< "Holder::Presentation_SendMsg1 Elapsed time: "<< time << " micro second" << endl;
#endif
    return 0;
}

int Holder::Presentation_RecvMsg4(
        u_char *n_h, int n_h_size,
        u_char *n_c, int n_c_size,
        u_char *n_v, int n_v_size,
        Big *m, int m_size,
        G1 *Presentation_Holder_B,
        Big *H0_B,
        G1 *Q,
        int *V, int V_size,
        int *H, int H_size,
        int List_BBZKP_index,
        ipk_t *ipk,
        G1 *d,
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
    unsigned char key[16];
    to_binary(this->K, 16, (char*)key);
    PRF(n, n_size, key, ciphertext, tag);
#ifdef DEBUG_INFO
    printf("Presentation_RecvMsg4 ciphertext is \n");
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
    G1 h0_r = pfc->mult(h[0], r);
    (*Presentation_Holder_B) = (*Q) + h0_r;
    pfc->start_hash();
    pfc->add_to_hash(*Presentation_Holder_B);
    Big H0_Q_h0_r = pfc->finish_hash_to_group();
#ifdef DEBUG_INFO
    cout << "H0_Q_h0_r = " << H0_Q_h0_r << endl;
    cout << "H0_B="<< (*H0_B) << endl;
#endif
    if(H0_Q_h0_r == (*H0_B)) {
        // printf("RecvMsg4 H0_Q_h0_r == (*H0_B)\n");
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
    Big r1 = List_BBZKP.eta[List_BBZKP_index];
#ifdef DEBUG_INFO
    cout<< "r1 = " << r1 << endl;
#endif
    Big r2;
    pfc->random(r2);

    Big r3 = inverse(r1, p);
#ifdef DEBUG_INFO
    cout<< "r3 = " << r3 << endl;
#endif
    Big r2_r3 = (r2 * r3) % p;
    Big s1_tmp = (List_H.segma.s_bar - r2_r3) % p;
    Big s1 = (s1_tmp - r) % p;

    /*
    step 5.
    */

    G1 h0_s_bar = pfc->mult(h[0], List_H.segma.s_bar);
    Big BIG_ZERO = 0;
    G1 G1_ZERO = pfc->mult(*g, BIG_ZERO);
    G1 h_m_pai = G1_ZERO;
    for(int i=0;i<l_dimension;i++) {
        G1 h_m = pfc->mult(h[i + 1], m[i]);
        h_m_pai = h_m_pai + h_m;
    }
    G1 w_usk = pfc->mult(ipk->w, usk.z);
    G1 g1_h0_s_bar = (*g1) + h0_s_bar;

    G1 Q_w_usk = (*Q) + w_usk;
    G1 b_tmp = g1_h0_s_bar + Q_w_usk;
    G1 b = b_tmp + h_m_pai;

    G1 b_r1 = pfc->mult(b, r1);
    Big r2_negate = r2;
    r2_negate.negate();

    G1 h0_r2_negate = pfc->mult(h[0], r2_negate);
    (*d) = b_r1 + h0_r2_negate;

    /*
    step 6. 
    step 7
    */
    (pai_prime->pai_i).e_prime = List_BBZKP.pai[List_BBZKP_index].e_prime;
    (pai_prime->pai_i).s_prime = List_BBZKP.pai[List_BBZKP_index].s_prime;

    Big usk_tilde;
    Big e_tilde;
    Big s1_tilde;
    Big r2_tilde;
    Big r3_tilde;
    Big m_tilde[H_size];
    pfc->random(usk_tilde);
    pfc->random(e_tilde);
    pfc->random(s1_tilde);
    pfc->random(r2_tilde);
    pfc->random(r3_tilde);
    for(int i=0;i<H_size;i++) {
        pfc->random(m_tilde[i]);
    }
#ifdef DEBUG_INFO
    printf("n is \n");
    BIO_dump_fp(stdout, (const char *)n, n_size);
#endif
    // Big Big_n = from_binary(n_size, (char*)n);
    Big Big_n = from_binary(n_size, (char*)n) % p;
#ifdef DEBUG_INFO
    cout<< "Big_n:" << Big_n << endl;
#endif
    pfc->start_hash();
    pfc->add_to_hash(Big_n);
    pfc->add_to_hash(List_BBZKP.A_prime[List_BBZKP_index]);
    pfc->add_to_hash(List_BBZKP.A_bar[List_BBZKP_index]);
    pfc->add_to_hash(*d);
    (pai_prime->pai_bar).c = pfc->finish_hash_to_group();

    Big c_usk = ((pai_prime->pai_bar).c * usk.z) % p;
    (pai_prime->pai_bar).usk_bar = (usk_tilde - c_usk ) % p;
    Big c_e = ((pai_prime->pai_bar).c * List_H.segma.e) % p;
    (pai_prime->pai_bar).e_bar = (e_tilde - c_e) % p;
    Big c_s1 = ((pai_prime->pai_bar).c * s1) % p;
    (pai_prime->pai_bar).s1_bar = (s1_tilde - c_s1) % p;
    Big c_r2 = ((pai_prime->pai_bar).c * r2) % p;
    (pai_prime->pai_bar).r2_bar = (r2_tilde - c_r2) % p;
    Big c_r3 = ((pai_prime->pai_bar).c * r3) % p;
    (pai_prime->pai_bar).r3_bar = (r3_tilde - c_r3) % p;
    for(int i=0;i<H_size;i++) {
        Big c_m = ((pai_prime->pai_bar).c * m[H[i]]) % p;
        (pai_prime->pai_bar).m_bar[i] = (m_tilde[i] - c_m) % p;
    }

    Big e_tilde_negate = e_tilde;
    e_tilde_negate.negate();
    G1 A_prime_e_tilde_negate = 
        pfc->mult(List_BBZKP.A_prime[List_BBZKP_index], e_tilde_negate);
    G1 h0_r2_tilde = pfc->mult(h[0], r2_tilde);
    (pai_prime->pai_bar).Gamma_tilde_1 = A_prime_e_tilde_negate + h0_r2_tilde;

    Big r3_tilde_negate = r3_tilde;
    r3_tilde_negate.negate();
    G1 d_r3_tilde_negate = pfc->mult(*d, r3_tilde_negate);
    G1 h0_s1_tilde = pfc->mult(h[0], s1_tilde);
    G1 w_usk_tilde = pfc->mult(ipk->w, usk_tilde);
    G1 h_m_tilde_pai = G1_ZERO;
    for(int i=0;i<H_size;i++) {
        G1 h_m_tilde = pfc->mult(h[H[i] + 1], m_tilde[i]);
        h_m_tilde_pai = h_m_tilde_pai + h_m_tilde;
    }
    G1 d_r3_tilde_negate_h0_s1_tilde = d_r3_tilde_negate + h0_s1_tilde;
    G1 w_usk_tilde_h_m_tilde_pai = w_usk_tilde + h_m_tilde_pai;
    (pai_prime->pai_bar).Gamma_tilde_2 = d_r3_tilde_negate_h0_s1_tilde + w_usk_tilde_h_m_tilde_pai;
#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    // cout<<"Holder::Presentation_RecvMsg4 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    time = elapsedTime / (double)1000000;
    // cout<< "Holder::Presentation_RecvMsg4 Elapsed time: "<< time << " micro second" << endl;
#endif
    return 0;
}

int Holder::Presentation_SendMsg5(
    G1 *A_prime_i,
    G1 *A_bar_i,
    G1 *d,
    Presentation_pai_prime_t *pai_prime
)
{
    return 0;
}

