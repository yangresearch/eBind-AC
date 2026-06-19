#ifndef EBIND_P256_H
#define EBIND_P256_H


#include "miracl_lib/miracl.h"    /* Core MIRACL definitions */
#include "miracl_lib/big.h"      /* Big integers */
#include "miracl_lib/ecn.h"      /* ECC over prime fields */
#include "aesccm/aesccm.h"
#include "util.h"
#include <ctype.h>
#include <openssl/bio.h>
#include <openssl/rand.h>

#define l_dimension 25
#define I_attributes 18
#define V_attributes 14
#define l_dimension_add_two (l_dimension + 2)
#define H_attributes (l_dimension - I_attributes)
#define HH_attributes (l_dimension - V_attributes)
#define lambda 256
#define n_credential_show_times 10      //BBZKP
#define N 100   //Repeat times, to get average time


// #define DEBUG_INFO
#define TIMER_INFO

#define AES_SECURITY 128

class ipk_t{
public:
    epoint * w;
    ipk_t() {
        w = epoint_init();
    }
    ~ipk_t() {
        epoint_free(w);
    }
};

class isk_t{
public:
    big x;
    isk_t() {
        x = mirvar(0);
    }
    ~isk_t() {
        mirkill(x);
    }
};


class usk_t{
public:
    big z;
    usk_t() {
        z = mirvar(0);
    }
    ~usk_t() {
        mirkill(z);
    }
};

class upk_t{
public:
    epoint * Z;
    upk_t() {
        Z = epoint_init();
    }
    ~upk_t() {
        epoint_free(Z);
    }
};

class join_card_pai_t{
public:
    big c;
    big uid_bar;
    big r_bar;
    epoint * Gamma_tilde;
    join_card_pai_t() {
        c = mirvar(0);
        uid_bar = mirvar(0);
        r_bar = mirvar(0);
        Gamma_tilde = epoint_init();
    }
    ~join_card_pai_t() {
        mirkill(c);
        mirkill(uid_bar);
        mirkill(r_bar);
        epoint_free(Gamma_tilde);
    }
};

class join_hold_pai_prime_t{
public:
    big c;
    big usk_bar;
    big r_bar;
    big s_bar_prime;
    big m_bar[H_attributes];
    epoint * upk_tilde;
    epoint * Gamma_tilde_1;
    epoint * Gamma_tilde_2;
    join_hold_pai_prime_t() {
        c = mirvar(0);
        usk_bar = mirvar(0);
        r_bar = mirvar(0);
        s_bar_prime = mirvar(0);
        for(int i=0;i<H_attributes;i++) {
            m_bar[i] = mirvar(0);
        }
        upk_tilde = epoint_init();
        Gamma_tilde_1 = epoint_init();
        Gamma_tilde_2 = epoint_init();
    }
    ~join_hold_pai_prime_t() {
        mirkill(c);
        mirkill(usk_bar);
        mirkill(r_bar);
        mirkill(s_bar_prime);
        for(int i=0;i<H_attributes;i++) {
            mirkill(m_bar[i]);
        }
        epoint_free(upk_tilde);
        epoint_free(Gamma_tilde_1);
        epoint_free(Gamma_tilde_2);
    }
};

class segma_t{
public:
    epoint * A;
    big e;
    big s_bar;
    segma_t() {
        A = epoint_init();
        e = mirvar(0);
        s_bar = mirvar(0);
    }
    ~segma_t() {
        epoint_free(A);
        mirkill(e);
        mirkill(s_bar);
    }
};

class List_H_t{
public:
    epoint * C;
    epoint * Q;
    big K;
    epoint * C_L;
    epoint * phi;
    segma_t segma;
    List_H_t() {
        C = epoint_init();
        Q = epoint_init();
        C_L = epoint_init();
        phi = epoint_init();
        K = mirvar(0);
    }
    ~List_H_t() {
        epoint_free(C);
        epoint_free(Q);
        epoint_free(C_L);
        epoint_free(phi);
        mirkill(K);
    }
};

class List_I_t{
public:
    epoint * A;
    big e;
    List_I_t() {
        A = epoint_init();
        e = mirvar(0);
    }
    ~List_I_t() {
        epoint_free(A);
        mirkill(e);
    }
};

class join_hold_pai_tilde_t{
public:
    big c;
    big isk_bar;
    epoint * phi_tilde;
    epoint * ipk_tilde;
    join_hold_pai_tilde_t() {
        c = mirvar(0);        
        isk_bar = mirvar(0);
        phi_tilde = epoint_init();
        ipk_tilde = epoint_init();
    }
    ~join_hold_pai_tilde_t() {
        mirkill(c);
        mirkill(isk_bar);
        epoint_free(phi_tilde);
        epoint_free(ipk_tilde);
    }
};


class BBZKP_pai_t{
public:
    big e_prime;
    big s_prime;
    BBZKP_pai_t() {
        e_prime = mirvar(0);
        s_prime = mirvar(0);
    }
    ~BBZKP_pai_t() {
        mirkill(e_prime);
        mirkill(s_prime);
    }
};

class List_BBZKP_t{
public:
    epoint * A_prime[n_credential_show_times];
    epoint * A_bar[n_credential_show_times];
    big eta[n_credential_show_times];
    BBZKP_pai_t pai[n_credential_show_times];
    List_BBZKP_t() {
        for(int i=0;i<n_credential_show_times;i++) {
            A_prime[i] = epoint_init();
        }
        for(int i=0;i<n_credential_show_times;i++) {
            A_bar[i] = epoint_init();
        }
        for(int i=0;i<n_credential_show_times;i++) {
            eta[i] = mirvar(0);
        }
    }
    ~List_BBZKP_t() {
        for(int i=0;i<n_credential_show_times;i++) {
            epoint_free(A_prime[i]);
        }
        for(int i=0;i<n_credential_show_times;i++) {
            epoint_free(A_bar[i]);
        }
        for(int i=0;i<n_credential_show_times;i++) {
            mirkill(eta[i]);
        }
    }
};

class pai_bar_t{
public:
    big c;
    big usk_bar;
    big e_bar;
    big s1_bar;
    big r2_bar;
    big r3_bar;
    big m_bar[HH_attributes];
    epoint * Gamma_tilde_1;
    epoint * Gamma_tilde_2;
    pai_bar_t() {
        c = mirvar(0);
        usk_bar = mirvar(0);
        e_bar = mirvar(0);
        s1_bar = mirvar(0);
        r2_bar = mirvar(0);
        r3_bar = mirvar(0);
        for(int i=0;i<HH_attributes;i++) {
            m_bar[i] = mirvar(0);
        }
        Gamma_tilde_1 = epoint_init();
        Gamma_tilde_2 = epoint_init();
    }
    ~pai_bar_t() {
        mirkill(c);
        mirkill(usk_bar);
        mirkill(e_bar);
        mirkill(s1_bar);
        mirkill(r2_bar);
        mirkill(r3_bar);
        for(int i=0;i<HH_attributes;i++) {
            mirkill(m_bar[i]);
        }
        epoint_free(Gamma_tilde_1);
        epoint_free(Gamma_tilde_2);
    }
};


class Presentation_pai_prime_t{
public:
   BBZKP_pai_t pai_i;
   pai_bar_t pai_bar;
   Presentation_pai_prime_t() {
    }
    ~Presentation_pai_prime_t() {
    }
};

#endif  // EBIND_P256_H