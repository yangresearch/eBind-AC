#include "Holder.h"
#include <cstdlib>
#include <ctime>

Holder::Holder(PFC *p, G1 *g1, G2 *g2, G1 *h, Big uid, Big K, G1 *Q)
{
    this->pfc = p;
    this->g1 = g1;
    this->g2 = g2;
    this->h = h;
    this->uid = uid;
    this->K = K;
    this->Q = Q;
}

Holder::~Holder()
{

}

int Holder::Join_RecvMsg3(u_char *n_I, int n_I_size, 
    u_char *n_c, int n_c_size,
    Big *m, int m_size,
    int *H, int H_size,
    G1 *C,
    join_holder_pai_prime_t *pai_prime)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    double ms;
    cout<<"Holder::Join_RecvMsg3 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    Big p = pfc->order();
    pfc->random(s_prime);

    G1 h0_s_prime = pfc->mult(h[0], s_prime);

    Big BIG_ZERO = 0;
    G1 G1_ZERO = pfc->mult(*g1, BIG_ZERO);
    G1 h_m_pai = G1_ZERO;
    for(int i=0;i<H_size;i++) {
        // cout<< "i is:" << i << " H[i] is :"<< H[i] << " h[H[i] + 1] is :" << h[H[i] + 1].g << " m[H[i]] is: " << m[H[i]]<< endl;
        G1 h_m = pfc->mult(h[H[i] + 1], m[H[i]]);
        h_m_pai = h_m_pai + h_m;
    }

    (*C) = h0_s_prime + h_m_pai;
#ifdef DEBUG_INFO
    cout << "C is " << C->g << endl;
#endif
    uint8_t ciphertext[128] = {0};
    uint8_t tag[128] = {0};
    unsigned char key[1024];
    to_binary(this->K, sizeof(key), (char*)key);
    if(AES_SECURITY == 256) {
        PRF_P256(n_c, n_c_size, key, ciphertext, tag);
    } else {
        PRF(n_c, n_c_size, key, ciphertext, tag);
    }
#ifdef DEBUG_INFO
    printf("Join_RecvMsg3 ciphertext is \n");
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
    /*
    start pai_prime
    */
    Big s_tilde_prime;
    Big m_tilde[H_size];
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
    pfc->add_to_hash(*C);
    for(int i=0;i<H_size;i++) {
        Big big_tmp = H[i];
        pfc->add_to_hash(big_tmp);
    }
    pai_prime->c = pfc->finish_hash_to_group();
#ifdef DEBUG_INFO
    cout << "pai_prime->c:" << pai_prime->c << endl;
#endif
    Big c_s_prime = (pai_prime->c * s_prime) % p;
    pai_prime->s_bar_prime = (s_tilde_prime - c_s_prime) % p;

    for(int i=0;i<H_size;i++) 
    {
        Big c_m = ( pai_prime->c * m[H[i]]) % p;
        pai_prime->m_bar[i] = (m_tilde[i] - c_m) % p;
    }

    G1 h0_s_tilde_prime = pfc->mult(h[0], s_tilde_prime);

    G1 h_m_tiler_pai = G1_ZERO;
    for(int i=0;i<H_size;i++) {
        G1 h_m_tilde = pfc->mult(h[H[i] + 1], m_tilde[i]);
        h_m_tiler_pai = h_m_tiler_pai + h_m_tilde;
    }

    pai_prime->Gamma_tilde =  h0_s_tilde_prime + h_m_tiler_pai;
#ifdef DEBUG_INFO
    cout << "pai_prime->Gamma_tilde is:" << pai_prime->Gamma_tilde.g << endl;
#endif
#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    cout<<"Holder::Join_RecvMsg3 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    ms = elapsedTime / (double)1000000;
    cout<< "Holder::Join_RecvMsg3 Elapsed time: "<< ms << " micro second" << endl;
#endif
    return 0;
}

int Holder::Join_SendMsg4(G1 *C,
    int *H, int H_size, 
    join_holder_pai_prime_t *pai_prime)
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
    G1 *C)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    double ms;
    cout<<"Holder::Join_RecvMsg5 timer start" << endl;
    clock_gettime(CLOCK_MONOTONIC, &start);
#endif
    G2 g2_e = pfc->mult(*g2, *e);
    G2 w_g2_e = ipk->w + g2_e;
    GT e1 = pfc->pairing(w_g2_e, *A);

    Big p = pfc->order();
    Big s_s_prime = ((*s) + s_prime) % p;
    Big s_bar = (s_s_prime + r) % p;
    G1 h0_s_bar = pfc->mult(h[0], s_bar);

    Big BIG_ZERO = 0;
    G1 G1_ZERO = pfc->mult(*g1, BIG_ZERO);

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
    G1 Q_h_m_pai = (*Q) + h_m_pai;
    G1 C_L = g1_h0_s_bar + Q_h_m_pai;
#ifdef DEBUG_INFO
    cout<< "RecvMsg5 C_L is:" << C_L.g << endl;
#endif
    GT e2 = pfc->pairing(*g2, C_L);
#ifdef DEBUG_INFO
    cout<< "e1 is:" << e1.g << endl;
    cout<< "e2 is:" << e2.g << endl;
#endif
    if(e1 == e2) {
        // printf("join recv msg5 e1 == e2\n");
    } else {
        printf("join recv msg5 e1 != e2\n");
        return 3;
    }

    
    List_H.C = (*C);
    List_H.Q = (*Q);
    List_H.segma.A = (*A);
    List_H.segma.e = (*e);
    List_H.segma.s_bar = s_bar;
    this->m = m;
    this->m_size = m_size;
#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    cout<<"Holder::Join_RecvMsg5 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    ms = elapsedTime / (double)1000000;
    cout<< "Holder::Join_RecvMsg5 Elapsed time: "<< ms << " micro second" << endl;
#endif
    return 0;
}

int Holder::Presentation_SendMsg1(u_char *n_h, int n_h_size)
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    double ms;
    cout<<"Holder::Presentation_SendMsg1 timer start" << endl;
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
    cout<<"Holder::Presentation_SendMsg1 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    ms = elapsedTime / (double)1000000;
    cout<< "Holder::Presentation_SendMsg1 Elapsed time: "<< ms << " micro second" << endl;
#endif
    return 0;
}

int Holder::Presentation_RecvMsg4(
        u_char *n_h, int n_h_size,
        u_char *n_c, int n_c_size,
        u_char *n_v, int n_v_size,
        Big *m, int m_size,
        G1 *Presentation_Card_B,
        int *V, int V_size,
        int *H, int H_size,
        ipk_t *ipk,
        G1 *A_prime, 
        G1 *A_bar,
        G1 *d,
        Presentation_pai_prime_t *pai_prime
    )
{
#ifdef TIMER_INFO
    struct timespec start, end;
    long long elapsedTime;
    double ms;
    cout<<"Holder::Presentation_RecvMsg4 timer start" << endl;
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
    unsigned char key[1024];
    to_binary(this->K, sizeof(key), (char*)key);
    if(AES_SECURITY == 256) {
        PRF_P256(n, n_size, key, ciphertext, tag);
    } else {
        PRF(n, n_size, key, ciphertext, tag);
    }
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
    r = from_binary(16, (char*)ciphertext) % p;
#ifdef DEBUG_INFO
    cout<< "r:" << r << endl;
#endif
    G1 h0_r = pfc->mult(h[0], r);
    G1 Q_h0_r = List_H.Q + h0_r;
#ifdef DEBUG_INFO
    cout << "Q_h0_r = " << Q_h0_r.g << endl;
    cout << "Presentation_Card_B="<< Presentation_Card_B->g << endl;
#endif
    if(Q_h0_r == (*Presentation_Card_B)) {
        // printf("Presentation_RecvMsg4 Q_h0_r == (*Presentation_Card_B)\n");
    } else {
        printf("Presentation_RecvMsg4 Q_h0_r != (*Presentation_Card_B)\n");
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
    Big r1;
    pfc->random(r1);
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

    (*A_prime) = pfc->mult(List_H.segma.A, r1);

    G1 h0_s_bar = pfc->mult(h[0], List_H.segma.s_bar);
    Big BIG_ZERO = 0;
    G1 G1_ZERO = pfc->mult(*g1, BIG_ZERO);
    G1 h_m_pai = G1_ZERO;
    for(int i=0;i<l_dimension;i++) {
        G1 h_m = pfc->mult(h[i + 1], m[i]);
        h_m_pai = h_m_pai + h_m;
    }
    G1 g1_h0_s_bar = (*g1) + h0_s_bar;
    G1 Q_h_m_pai = List_H.Q + h_m_pai;
    G1 b = g1_h0_s_bar + Q_h_m_pai;

    Big e_negate = List_H.segma.e;
    e_negate.negate();
    G1 A_prime_e_negate = pfc->mult(*A_prime, e_negate);
    G1 b_r1 = pfc->mult(b, r1);
    (*A_bar) = A_prime_e_negate + b_r1;

    Big r2_negate = r2;
    r2_negate.negate();
    G1 h0_r2_negate = pfc->mult(h[0], r2_negate);
    (*d) = b_r1 + h0_r2_negate;

    /*
    step 6. 
    step 7
    */
    /*
    7.1
    */
    Big e_tilde;
    Big s1_tilde;
    Big r2_tilde;
    Big r3_tilde;
    Big m_tilde[H_size];
    pfc->random(e_tilde);
    pfc->random(s1_tilde);
    pfc->random(r2_tilde);
    pfc->random(r3_tilde);
    for(int i=0;i<H_size;i++) {
        pfc->random(m_tilde[i]);
    }
    /*
    7.2
    */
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
    pfc->add_to_hash(*A_prime);
    pfc->add_to_hash(*A_bar);
    pfc->add_to_hash(*d);
    pai_prime->c = pfc->finish_hash_to_group();

    Big c_e = (pai_prime->c * List_H.segma.e) % p;
    pai_prime->e_bar = (e_tilde - c_e) % p;
    Big c_s1 = (pai_prime->c * s1) % p;
    pai_prime->s1_bar = (s1_tilde - c_s1) % p;
    /*7.3*/
    Big c_r2 = (pai_prime->c * r2) % p;
    pai_prime->r2_bar = (r2_tilde - c_r2) % p;
    Big c_r3 = (pai_prime->c * r3) % p;
    pai_prime->r3_bar = (r3_tilde - c_r3) % p;
    for(int i=0;i<H_size;i++) {
        Big c_m = (pai_prime->c * m[H[i]]) % p;
        pai_prime->m_bar[i] = (m_tilde[i] - c_m) % p;
    }
    /*7.4*/
    Big e_tilde_negate = e_tilde;
    e_tilde_negate.negate();
    G1 A_prime_e_tilde_negate = 
        pfc->mult(*A_prime, e_tilde_negate);
    G1 h0_r2_tilde = pfc->mult(h[0], r2_tilde);
    pai_prime->Gamma_tilde_1 = A_prime_e_tilde_negate + h0_r2_tilde;

    Big r3_tilde_negate = r3_tilde;
    r3_tilde_negate.negate();
    G1 d_r3_tilde_negate = pfc->mult(*d, r3_tilde_negate);
    G1 h0_s1_tilde = pfc->mult(h[0], s1_tilde);
    G1 h_m_tilde_pai = G1_ZERO;
    for(int i=0;i<H_size;i++) {
        G1 h_m_tilde = pfc->mult(h[H[i] + 1], m_tilde[i]);
        h_m_tilde_pai = h_m_tilde_pai + h_m_tilde;
    }
    G1 d_r3_tilde_negate_h0_s1_tilde = d_r3_tilde_negate + h0_s1_tilde;
    pai_prime->Gamma_tilde_2 = d_r3_tilde_negate_h0_s1_tilde + h_m_tilde_pai;
#ifdef TIMER_INFO
    clock_gettime(CLOCK_MONOTONIC, &end);
    cout<<"Holder::Presentation_RecvMsg4 timer end" << endl;
    elapsedTime = (end.tv_sec - start.tv_sec) * 1000000000l + (end.tv_nsec - start.tv_nsec);
    ms = elapsedTime / (double)1000000;
    cout<< "Holder::Presentation_RecvMsg4 Elapsed time: "<< ms << " micro second" << endl;
#endif
    return 0;
}

int Holder::Presentation_SendMsg5(
    G1 *A_prime, 
    G1 *A_bar,
    G1 *d,
    Presentation_pai_prime_t *pai_prime
)
{
    return 0;
}

