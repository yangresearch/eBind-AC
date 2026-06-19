#ifndef HOLDER_H
#define HOLDER_H

#include "cbAC.h"
#include "unistd.h"

class Holder
{
// private:
public:
    PFC *pfc;
    G1 *g1;
    G2 *g2;
    G1 *h;
    usk_t usk;
    upk_t upk;
    Big uid;
    Big K;
    G1 *Q;
    Big s_prime;
    Big r;
    Big *m;
    int m_size;
    // Big m[l_attributes];
    List_H_t List_H;
public:
    Holder(PFC *p, G1 *g1, G2 *g2, G1 *h, Big uid, Big K, G1 *Q );
    ~Holder();
    int Join_RecvMsg3(u_char *n_I, int n_I_size, 
        u_char *n_c, int n_c_size,
        Big *m, int m_size,
        int *H, int H_size,
        G1 *C,
        join_holder_pai_prime_t *pai_prime);
    int Join_SendMsg4(G1 *C,
        int *H, int H_size, 
        join_holder_pai_prime_t *pai_prime);
    int Join_RecvMsg5(int *H, int H_size, 
        int *I, int I_size,
        G1 *Q,
        ipk_t *ipk,
        Big *m, int m_size,
        Big *e,
        Big *s,
        G1 *A,
        G1 *C);


    int Presentation_SendMsg1(u_char *n_h, int n_h_size);

    int Presentation_RecvMsg4(
        u_char *n_h, int n_h_size,
        u_char *n_c, int n_c_size,
        u_char *n_v, int n_v_size,
        Big *m, int m_size,
        G1 *Presentation_Holder_B,
        int *V, int V_size,
        int *H, int H_size,
        ipk_t *ipk,
        G1 *A_prime, 
        G1 *A_bar,
        G1 *d,
        Presentation_pai_prime_t *pai_prime
    );

    int Presentation_SendMsg5(
        G1 *A_prime, 
        G1 *A_bar,
        G1 *d,
        Presentation_pai_prime_t *pai_prime
    );
    
};

#endif