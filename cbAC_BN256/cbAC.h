#ifndef CBAC_H
#define CBAC_H

// #define MR_PAIRING_BN    // AES-128 or AES-192 security
// #define AES_SECURITY 128

#include "miracl_lib/pairing_3.h"
#include "aesccm/aesccm.h"
#include <ctype.h>
#include <openssl/bio.h>
#include <openssl/rand.h>

#define l_dimension 8
#define I_attributes 5
#define V_attributes 4
#define l_dimension_add_two (l_dimension + 2)
#define H_attributes (l_dimension - I_attributes)
#define HH_attributes (l_dimension - V_attributes)
#define lambda 128
#define n_credential_show_times 10


// #define DEBUG_INFO
#define TIMER_INFO


typedef struct _ipk_t{
    G2 w;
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

typedef struct _join_holder_pai_prime_t{
    Big c;
    Big s_bar_prime;
    Big m_bar[H_attributes];
    G1 Gamma_tilde;
} join_holder_pai_prime_t;

typedef struct _join_holder_segma_t{
    G1 A;
    Big e;
    Big s_bar;
} join_holder_segma_t;

typedef struct _List_H_t{
    G1 C;
    G1 Q;
    Big K;
    join_holder_segma_t segma;
} List_H_t;

typedef struct _List_I_t{
    G1 A;
    Big e;
} List_I_t;


typedef struct _Presentation_pai_prime_t{
    Big c;
    Big e_bar;
    Big s1_bar;
    Big r2_bar;
    Big r3_bar;
    Big m_bar[HH_attributes];
    G1 Gamma_tilde_1;
    G1 Gamma_tilde_2;
} Presentation_pai_prime_t;


#endif //CBAC_H