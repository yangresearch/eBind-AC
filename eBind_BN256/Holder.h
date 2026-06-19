#ifndef HOLDER_H
#define HOLDER_H

#include "eBind.h"
#include "unistd.h"

class Holder
{
// private:
public:
    PFC *pfc;
    G1 *g;
    G1 *g1;
    G1 *h;
    usk_t usk;
    upk_t upk;
    Big uid;
    Big K;
    G1 *Q;
    Big s_prime;
    Big r;
    // Big m[l_attributes];
    List_H_t List_H;
    List_BBZKP_t List_BBZKP;
public:
    Holder(PFC *p, G1 *g, G1 *g1, G1 *h, Big uid, Big K, G1 *Q );
    ~Holder();
    int UKeyGen();
    int getUpk(upk_t *upk);
    int Join_RecvMsg3(u_char *n_I, int n_I_size, 
        u_char *n_c, int n_c_size,
        join_card_pai_t *pai,
        ipk_t *ipk,
        Big *m, int m_size,
        int *H, int H_size,
        G1 *C,
        join_hold_pai_prime_t *pai_prime, double &time);
    int Join_SendMsg4(upk_t *upk, G1 *C,
        int *H, int H_size, 
        join_hold_pai_prime_t *pai_prime);
    int Join_RecvMsg5(int *H, int H_size, 
        int *I, int I_size,
        G1 *Q,
        ipk_t *ipk,
        Big *m, int m_size,
        Big *e,
        Big *s,
        G1 *A,
        join_hold_pai_tilde_t *pai_tilde,
        G1 *phi, G1 *C, double &time);

    
    int BBZKP_step1(G1 *A, G1 *phi, 
        Big *eta,
        G1 *A_prime, 
        G1 *A_bar, 
        double &time);
    int BBZKP_step3(
        Big *alpha,
        Big *beta,
        Big *eta,
        G1 *A_prime, 
        G1 *A_bar,
        G1 *Psi,
        Big *e_prime,
        Big *e_hat, 
        double &time);
    int BBZKP_step5(
        Big *s_prime,
        Big *s_hat,
        Big *alpha,
        G1 *A_prime, 
        G1 *A_bar,
        Big *e_prime,
        Big *eta, 
        double &time);

    int Presentation_SendMsg1(u_char *n_h, int n_h_size, double &time);

    int Presentation_RecvMsg4(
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
    );

    int Presentation_SendMsg5(
        G1 *A_prime_i,
        G1 *A_bar_i,
        G1 *d,
        Presentation_pai_prime_t *pai_prime
    );
    
};

#endif