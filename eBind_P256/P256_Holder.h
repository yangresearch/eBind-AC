#ifndef P256_HOLDER_H
#define P256_HOLDER_H

#include "P256_eBind.h"
#include "unistd.h"

class P256_Holder
{
// private:
public:
    miracl *mip;
    epoint *g;
    epoint *g1;
    epoint **h;
    big CURVE_ORDER;
    usk_t usk;
    upk_t upk;
    big uid;
    big K;
    epoint *Q;
    big s_prime;
    big r;
    List_H_t List_H;
    List_BBZKP_t List_BBZKP;
public:
    P256_Holder(miracl *m, epoint *g, epoint *g1, epoint **h, 
        big *uid, big *K, epoint *Q, big *CURVE_ORDER );
    ~P256_Holder();
    int UKeyGen();
    int getUpk(upk_t *upk);
    int Join_RecvMsg3(u_char *n_I, int n_I_size, 
        u_char *n_c, int n_c_size,
        join_card_pai_t *pai,
        ipk_t *ipk,
        big *m, int m_size,
        int *H, int H_size,
        epoint *C,
        join_hold_pai_prime_t *pai_prime,
        double &time);
    int Join_SendMsg4(upk_t *upk, epoint *C,
        int *H, int H_size, 
        join_hold_pai_prime_t *pai_prime);
    int Join_RecvMsg5(int *H, int H_size, 
        int *I, int I_size,
        epoint *Q,
        ipk_t *ipk,
        big *m, int m_size,
        big *e,
        big *s,
        epoint *A,
        join_hold_pai_tilde_t *pai_tilde,
        epoint *phi, epoint *C,
        double &time);

    
    int BBZKP_step1(epoint *A, epoint *phi, 
        big *eta,
        epoint **A_prime, 
        epoint **A_bar,
        double &time);
    int BBZKP_step3(
        big *alpha,
        big *beta,
        big *eta,
        epoint **A_prime, 
        epoint **A_bar,
        epoint **Psi,
        big *e_prime,
        big *e_hat,
        double &time);
    int BBZKP_step5(
        big *s_prime,
        big *s_hat,
        big *alpha,
        epoint **A_prime, 
        epoint **A_bar,
        big *e_prime,
        big *eta,
        double &time);

    int Presentation_SendMsg1(u_char *n_h, int n_h_size, double &time);

    int Presentation_RecvMsg4(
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
    );

    int Presentation_SendMsg5(
        epoint *A_prime_i,
        epoint *A_bar_i,
        epoint *d,
        Presentation_pai_prime_t *pai_prime
    );
    
};

#endif  //P256_HOLDER_H