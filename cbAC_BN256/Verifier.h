#ifndef VERIFIER_H
#define VERIFIER_H

#include "cbAC.h"

class Verifier
{
private:
    PFC *pfc;
    G1 *g1;
    G2 *g2;
    G1 *h;
public:
    Verifier(PFC *p, G1 *g1, G2 *g2, G1 *h);
    ~Verifier();

    int Presentation_RecvMsg1(u_char *n_h, int n_h_size, u_char *n_v, int n_v_size);
    int Presentation_SendMsg2(u_char *n_h, int n_h_size, u_char *n_v, int n_v_size);
    int Presentation_RecvMsg3(G1 *B,  join_card_pai_t *pai);
    int Presentation_SendMsg4(
        u_char *n_c, int n_c_size,
        u_char *n_v, int n_v_size,
        int *V, int V_size,
        Big *m, int m_size,
        G1 *B
    );
    int Presentation_RecvMsg5(
        u_char *n_h, int n_h_size,
        u_char *n_c, int n_c_size,
        u_char *n_v, int n_v_size,
        int *V, int V_size,
        int *H, int H_size,
        Big *m, int m_size,
        G1 *A_prime, 
        G1 *A_bar,
        G1 *d,
        Presentation_pai_prime_t *pai_prime,
        G1 *B,
        join_card_pai_t *pai
    );

    int verify_x_pai(
        u_char *n_v, int n_v_size,
        G1 *B,
        join_card_pai_t *pai);

    int verify_x_prime_pai_prime(
        u_char *n, int n_size,
        int *V, int V_size,
        int *H, int H_size,
        Big *m, int m_size,
        G1 *A_prime, 
        G1 *A_bar,
        G1 *d,
        Presentation_pai_prime_t *pai_prime,
        G1 *B
    );
};

#endif