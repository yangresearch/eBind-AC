#ifndef ISSUER_H
#define ISSUER_H

#include "cbAC.h"
#include "Card.h"
#include "aesccm/aesccm.h"


class Issuer
{
// private:
public:
    PFC *pfc;
    G1 *g1;
    G2 *g2;
    G1 *h;
    Big x;
    ipk_t ipk;
    isk_t isk;
    List_I_t List_I;
public:
    Issuer();
    Issuer(PFC *p, G1 *g1, G2 *g2, G1 *h );
    ~Issuer();
    int IKeyGen();
    int getIpk(ipk_t *ipk);
    int IInit(Big *uid, Big *K, G1 *Q);

    int Join_SendMsg1(u_char *n_I, int n_I_size);
    int Join_RecvMsg2(u_char *n_c, int n_c_size,
        G1 *B, 
        join_card_pai_t *pai);
    int Join_SendMsg3(u_char *n_c, int n_c_size,
        G1 *B, 
        join_card_pai_t *pai);
    int Verify_x_pai(
        u_char *n_I, int n_I_size,
        G1 *B, 
        join_card_pai_t *pai);
    int Verify_x_prime_pai_prime(G1 *C,
        int *H, int H_size, 
        int *I, int I_size,
        u_char *n_I, int n_I_size,
        G1 *B, 
        G1 *Q,
        Big *m, int m_size,
        join_holder_pai_prime_t *pai_prime);
    int Join_RecvMsg4(G1 *C,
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
        G1 *A);
    int Join_SendMsg5(int *H, int H_size, 
        int *I, int I_size,
        G1 *Q,
        Big *m, int m_size,
        Big *e,
        Big *s,
        G1 *A);

    int BBZKP_step2(G1 *A, 
        Big *tau,
        G1 *Psi);
    int BBZKP_step4(
        Big *tau,
        Big *e_hat,
        Big *s_hat);

};

#endif