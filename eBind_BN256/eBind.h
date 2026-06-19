#ifndef EBIND_H
#define EBIND_H

// #define MR_PAIRING_BN    // AES-128 or AES-192 security
// #define AES_SECURITY 128

#include "miracl_lib/pairing_3.h"
#include "aesccm/aesccm.h"
#include <ctype.h>
#include <openssl/bio.h>
#include <openssl/rand.h>

#define l_dimension 5
#define I_attributes 3
#define V_attributes 3
#define l_dimension_add_two (l_dimension + 2)
#define H_attributes (l_dimension - I_attributes)
#define HH_attributes (l_dimension - V_attributes)
#define lambda 128
#define n_credential_show_times 50
#define N 100 //Repeat times to get average time


// #define DEBUG_INFO
#define TIMER_INFO


typedef struct _ipk_t{
    G1 w;
} ipk_t;

typedef struct _isk_t{
    Big x;
} isk_t;


typedef struct _usk_t{
    Big z;
} usk_t;

typedef struct _upk_t{
    G1 Z;
} upk_t;

typedef struct _join_card_pai_t{
    Big c;
    Big uid_bar;
    Big r_bar;
    G1 Gamma_tilde;
} join_card_pai_t;

typedef struct _join_hold_pai_prime_t{
    Big c;
    Big usk_bar;
    Big r_bar;
    Big s_bar_prime;
    Big m_bar[H_attributes];
    G1 upk_tilde;
    G1 Gamma_tilde_1;
    G1 Gamma_tilde_2;
} join_hold_pai_prime_t;

typedef struct _segma_t{
    G1 A;
    Big e;
    Big s_bar;
} segma_t;

typedef struct _List_H_t{
    G1 C;
    G1 Q;
    Big K;
    G1 C_L;
    G1 phi;
    segma_t segma;
} List_H_t;

typedef struct _List_I_t{
    G1 A;
    Big e;
} List_I_t;

typedef struct _join_hold_pai_tilde_t{
    Big c;
    Big isk_bar;
    G1 phi_tilde;
    G1 ipk_tilde;
} join_hold_pai_tilde_t;


typedef struct _BBZKP_pai_t{
    Big e_prime;
    Big s_prime;
} BBZKP_pai_t;

typedef struct _List_BBZKP_t{
    G1 A_prime[n_credential_show_times];
    G1 A_bar[n_credential_show_times];
    Big eta[n_credential_show_times];
    BBZKP_pai_t pai[n_credential_show_times];
} List_BBZKP_t;

typedef struct _pai_bar_t{
    Big c;
    Big usk_bar;
    Big e_bar;
    Big s1_bar;
    Big r2_bar;
    Big r3_bar;
    Big m_bar[HH_attributes];
    G1 Gamma_tilde_1;
    G1 Gamma_tilde_2;
} pai_bar_t;


typedef struct _Presentation_pai_prime_t{
   BBZKP_pai_t pai_i;
   pai_bar_t pai_bar;
} Presentation_pai_prime_t;

#endif