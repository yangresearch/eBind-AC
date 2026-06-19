#ifndef VERIFIER_H
#define VERIFIER_H

#include "eBind.h"

class Verifier
{
private:
    PFC *pfc;
    G1 *g;
    G1 *g1;
    G1 *h;
public:
    Verifier(PFC *p, G1 *g, G1 *g1, G1 *h);
    ~Verifier();

    int Presentation_RecvMsg1(u_char *n_h, int n_h_size, u_char *n_v, int n_v_size, double &time);
    int Presentation_SendMsg2(u_char *n_h, int n_h_size, u_char *n_v, int n_v_size);
    int Presentation_RecvMsg3(G1 *B,  Big *H0_B, join_card_pai_t *pai, double &time);
    int Presentation_SendMsg4(
        u_char *n_c, int n_c_size,
        u_char *n_v, int n_v_size,
        Big *m, int m_size,
        Big *H0_B);
    int Presentation_verify_x_pai(
        u_char *n_v, int n_v_size,
        G1 *B,
        join_card_pai_t *pai);
    int Presentation_verify_x_prime_pai_prime(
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
        ipk_t *ipk);
    int Presentation_RecvMsg5(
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
    );
};

#endif