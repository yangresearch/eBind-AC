#ifndef ISSUER_H
#define ISSUER_H

#include "P256_eBind.h"
#include "P256_Card.h"
#include "aesccm/aesccm.h"


class P256_Issuer
{
// private:
public:
    miracl *mip;
    epoint *g;
    epoint *g1;
    epoint **h;
    big CURVE_ORDER;
    ipk_t ipk;
    isk_t isk;
    List_I_t List_I;
public:
    P256_Issuer();
    P256_Issuer(miracl *m, epoint *g, epoint *g1, epoint **h, 
        big *CURVE_ORDER);
    ~P256_Issuer();
    int IKeyGen();
    int CKeyGen(big *uid, big *K, epoint *Q);
    int getIpk(ipk_t *ipk);
    // bool setPFC(PFC *p);
    bool setG(epoint *g);

    int Join_SendMsg1(u_char *n_I, int n_I_size, double &time);
    int Join_RecvMsg2(u_char *n_c, int n_c_size,
        epoint *B, 
        join_card_pai_t *pai);
    int Join_SendMsg3(u_char *n_c, int n_c_size,
        epoint *B, 
        join_card_pai_t *pai);
    int Join_Verify_x_pai(
        u_char *n_I, int n_I_size,
        epoint *B, 
        join_card_pai_t *pai);
    int Join_Verify_x_prime_pai_prime(upk_t *upk, epoint *C,
        int *H, int H_size, 
        int *I, int I_size,
        u_char *n_I, int n_I_size,
        epoint *B, 
        epoint *Q,
        big *m, int m_size,
        join_hold_pai_prime_t *pai_prime);
    int Join_RecvMsg4(upk_t *upk, epoint *C,
        int *H, int H_size, 
        int *I, int I_size,
        u_char *n_I, int n_I_size,
        epoint *B, 
        epoint *Q,
        big *m, int m_size,
        join_card_pai_t *pai,
        join_hold_pai_prime_t *pai_prime,
        big *e,
        big *s,
        epoint *A,
        join_hold_pai_tilde_t *pai_tilde,
        double &time);
    int Join_SendMsg5(int *H, int H_size, 
        int *I, int I_size,
        epoint *Q,
        big *m, int m_size,
        big *e,
        big *s,
        epoint *A,
        join_hold_pai_tilde_t *pai_tilde);

    int BBZKP_step2(epoint *A, 
        big *tau,
        epoint **Psi,
        double &time);
    int BBZKP_step4(
        big *tau,
        big *e_hat,
        big *s_hat,
        double &time);

};

#endif