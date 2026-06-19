#ifndef P256_VERIFIER_H
#define P256_VERIFIER_H

#include "P256_eBind.h"

class P256_Verifier
{
private:
    miracl *mip;
    epoint *g;
    epoint *g1;
    epoint **h;
    big CURVE_ORDER;
public:
    P256_Verifier(miracl *m, epoint *g, epoint *g1, epoint **h, big *CURVE_ORDER);
    ~P256_Verifier();

    int Presentation_RecvMsg1(u_char *n_h, int n_h_size, u_char *n_v, int n_v_size, double &time);
    int Presentation_SendMsg2(u_char *n_h, int n_h_size, u_char *n_v, int n_v_size);
    int Presentation_RecvMsg3(epoint *B,  big *H0_B, join_card_pai_t *pai, double &time);
    int Presentation_SendMsg4(
        u_char *n_c, int n_c_size,
        u_char *n_v, int n_v_size,
        big *m, int m_size,
        big *H0_B);
    int Presentation_verify_x_pai(
        u_char *n_v, int n_v_size,
        epoint *B,
        join_card_pai_t *pai);
    int Presentation_verify_x_prime_pai_prime(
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
        ipk_t *ipk);
    int Presentation_RecvMsg5(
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
    );
};

#endif  //P256_VERIFIER_H