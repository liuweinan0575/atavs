#![no_std]
#[macro_use]
extern crate slice_as_array;
#[macro_use]
extern crate alloc;

use alloc::vec::Vec;
use bls12_381::{pairing, G1Projective, G2Projective, Scalar};
use byteorder::{BigEndian, ByteOrder};
use ff::Field;
use group::{Curve, Group, GroupEncoding};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use safe_paillier_rust::{decryption::decryption, encryption::encryption, keygen::{PublicKey, key_gen}};
use num_bigint::BigUint;


#[derive(Serialize, Deserialize)]
pub struct GSK {
    pub xi_1: Scalar,
    pub xi_2: Scalar,
    pub gamma: Scalar,
}

#[derive(Serialize, Deserialize)]
pub struct GPK {
    pub h: G1Projective,
    pub u: G1Projective,
    pub v: G1Projective,
    pub w: G2Projective,
    pub g1: G1Projective,
    pub g2: G2Projective,
}

pub struct SetUpResult {
    pub gpk: GPK,
    pub gsk: GSK,
}

#[derive(Serialize, Deserialize)]
pub struct ISK {
    pub x: Scalar,
    pub a_i: G1Projective,
}

#[derive(Serialize, Deserialize)]
pub struct Signature {
    pub t1: G1Projective,
    pub t2: G1Projective,
    pub t3: G1Projective,
    pub c: Scalar,
    pub sa: Scalar,
    pub sb: Scalar,
    pub sx: Scalar,
    pub s_delta1: Scalar,
    pub s_delta2: Scalar,
}

pub fn setup(rng: &mut impl RngCore) -> SetUpResult {
    let g1 = G1Projective::generator();
    let g2 = G2Projective::generator();

    let xi_1 = gen_rand_scalar(rng);
    let xi_2 = gen_rand_scalar(rng);

    let tmp = gen_rand_g1(rng);

    let u = tmp * xi_1;
    let v = tmp * xi_2;

    let h = u * xi_2;

    let gamma = gen_rand_scalar(rng);
    let w = g2 * gamma;

    let gsk = GSK { xi_1, xi_2, gamma };
    let gpk = GPK { h, u, v, w, g1, g2 };

    SetUpResult { gsk, gpk }
}

pub fn issue(gsk: &GSK, gpk: &GPK, rng: &mut impl RngCore) -> ISK {
    let x = gen_rand_scalar(rng);
    let tmp = (gsk.gamma + x).invert().unwrap();
    let a_i = gpk.g1 * tmp;

    ISK { a_i, x }
}

pub fn sign(isk: &ISK, gpk: &GPK, rng: &mut impl RngCore) -> Signature {
    let ISK { a_i, x } = isk;
    let GPK {
        h,
        u,
        v,
        w,
        g1: _,
        g2,
    } = gpk;

    let a = gen_rand_scalar(rng);
    let b = gen_rand_scalar(rng);

    let ra = gen_rand_scalar(rng);
    let rb = gen_rand_scalar(rng);
    let rx = gen_rand_scalar(rng);
    let r_delta1 = gen_rand_scalar(rng);
    let r_delta2 = gen_rand_scalar(rng);

    let t1 = u * a;
    let t2 = v * b;
    let t3 = a_i + h * (a + b);

    let delta1 = a * x;
    let delta2 = b * x;

    let r1 = u * ra;
    let r2 = v * rb;

    let a1 = pairing(&t3.to_affine(), &g2.to_affine());
    let a2 = pairing(&h.to_affine(), &w.to_affine());
    let a3 = pairing(&h.to_affine(), &g2.to_affine());

    let r3 = a1 * rx + a2 * (-ra - rb) + a3 * (-r_delta1 - r_delta2);

    let r4 = t1 * rx + u * -r_delta1;
    let r5 = t2 * rx + v * -r_delta2;

    let mut c: Vec<u8> = vec![];
    c.append(&mut t1.to_bytes().as_ref().to_vec());
    c.append(&mut t2.to_bytes().as_ref().to_vec());
    c.append(&mut t3.to_bytes().as_ref().to_vec());
    c.append(&mut r1.to_bytes().as_ref().to_vec());
    c.append(&mut r2.to_bytes().as_ref().to_vec());
    c.append(&mut r3.to_bytes().as_ref().to_vec());
    c.append(&mut r4.to_bytes().as_ref().to_vec());
    c.append(&mut r5.to_bytes().as_ref().to_vec());

    let c = calc_sha256_scalar(&c);

    let sa = ra + c * a;
    let sb = rb + c * b;
    let sx = rx + c * x;
    let s_delta1 = r_delta1 + c * delta1;
    let s_delta2 = r_delta2 + c * delta2;

    Signature {
        t1,
        t2,
        t3,
        c,
        sa,
        sb,
        sx,
        s_delta1,
        s_delta2,
    }
}

pub fn verify(signature: &Signature, gpk: &GPK) -> Result<(), ()> {
    let Signature {
        t1,
        t2,
        t3,
        c,
        sa,
        sb,
        sx,
        s_delta1,
        s_delta2,
    } = signature;

    let GPK { h, u, v, w, g1, g2 } = gpk;

    let r1_v = u * sa + t1 * -c;
    let r2_v = v * sb + t2 * -c;

    let a1_v = pairing(&t3.to_affine(), &g2.to_affine());
    let a2_v = pairing(&h.to_affine(), &w.to_affine());
    let a3_v = pairing(&h.to_affine(), &g2.to_affine());
    let a4_v = pairing(&t3.to_affine(), &w.to_affine());
    let a5_v = pairing(&g1.to_affine(), &g2.to_affine());

    let r3_v = a1_v * sx + a2_v * (-sa - sb) + a3_v * (-s_delta1 - s_delta2) + (a4_v - a5_v) * c;

    let r4_v = t1 * sx + u * -s_delta1;
    let r5_v = t2 * sx + v * -s_delta2;

    let mut c_v: Vec<u8> = vec![];
    c_v.append(&mut t1.to_bytes().as_ref().to_vec());
    c_v.append(&mut t2.to_bytes().as_ref().to_vec());
    c_v.append(&mut t3.to_bytes().as_ref().to_vec());
    c_v.append(&mut r1_v.to_bytes().as_ref().to_vec());
    c_v.append(&mut r2_v.to_bytes().as_ref().to_vec());
    c_v.append(&mut r3_v.to_bytes().as_ref().to_vec());
    c_v.append(&mut r4_v.to_bytes().as_ref().to_vec());
    c_v.append(&mut r5_v.to_bytes().as_ref().to_vec());

    let c_v = calc_sha256_scalar(&c_v);

    if c_v == *c {
        Ok(())
    } else {
        Err(())
    }
}

pub fn is_signed_member(isk: &ISK, signature: &Signature, gsk: &GSK) -> bool {
    let a_v = signature.t3 - (signature.t1 * gsk.xi_2 + signature.t2 * gsk.xi_1);

    isk.a_i == a_v
}

fn calc_sha256_scalar(vec: &[u8]) -> Scalar {
    let mut hasher = Sha256::new();
    hasher.update(vec);
    let hashed = hasher.finalize().to_vec();

    let mut schalar: Vec<u64> = vec![0; hashed.len() / 8];
    BigEndian::read_u64_into(&hashed, &mut schalar);
    let schalar = slice_as_array!(&schalar, [u64; 4]).unwrap();

    Scalar::from_raw(*schalar)
}

fn gen_rand_scalar(rng: &mut impl RngCore) -> Scalar {
    Scalar::random(rng)
}

fn gen_rand_g1(rng: &mut impl RngCore) -> G1Projective {
    G1Projective::random(rng)
}

pub fn gen_rangeproof(g:G1Projective,h:G1Projective,pk_a:Scalar,pk_b:Scalar, a_prime: u64, b_prime: u64, m_send: u64) -> (G1Projective, G1Projective, G1Projective, G1Projective, G1Projective, G1Projective, Scalar, Scalar, Scalar, Scalar) {
 
    let n_prime = Scalar::from(123456789u64); 

    let mut hasher = Sha256::new();
    hasher.update(pk_a.to_bytes());
    hasher.update(pk_b.to_bytes());
    let r_bytes = hasher.finalize();
    let r = Scalar::from_bytes(&r_bytes.as_slice().try_into().expect("Hash output should be 32 bytes")).unwrap();
    
    let m_send = Scalar::from(m_send);  
    let c = g * m_send + h * r;  
    let r_prime = Scalar::from(54489542u64); 
    let c1 = c - g * Scalar::from(a_prime-1); 
    let c2 = g * Scalar::from(b_prime+1) - c; 
    let c_prime = c1 * (Scalar::from(b_prime+1) - m_send) + g * r_prime; 

    let w = Scalar::from(387543u64); 
    let r_double_prime = Scalar::from(454555u64);  
    let c_double_prime = c_prime * w.pow(&[2,0,0,0]) + h * r_double_prime; 

    let m1 = Scalar::from(415645u64);
    let m2 = Scalar::from(22545450u64);
    let m3 = w.pow(&[2,0,0,0])*(Scalar::from(b_prime+1)-m_send)*(Scalar::from(1-a_prime)+m_send) -m1-m2;
    let m_sum = m1 + m2 + m3;
    let r1 = Scalar::from(154537u64);
    let r2 = Scalar::from(278587u64);
    let r3 = w.pow(&[2,0,0,0]) *(r*(Scalar::from(b_prime+1)-m_send)+r_prime)+r_double_prime -r1-r2;
    let c1_prime = g * m1 + h * r1;
    let c2_prime = g * m2 + h * r2;
    let c3_prime = g * m3 + h * r3;

    let s = Scalar::from(578768u64);
    let t = Scalar::from(7787843u64);

    let x = s * m_sum;
    let y = m1 + t * m2 + m3;
    let u = s * r1 + r2 + r3;
    let v = r1 + t * r2 + r3;
   
    let pi = (c1, c2, c_double_prime, c1_prime, c2_prime, c3_prime, x, y, u, v);

    pi
}

pub fn vef_rangeproof(s:u64,t:u64,c: G1Projective, g: G1Projective,h:G1Projective,a_prime:u64, b_prime:u64, pi: (G1Projective, G1Projective, G1Projective, G1Projective, G1Projective, G1Projective, Scalar, Scalar, Scalar, Scalar)) ->u32 {

    let (c1, c2, c_double_prime, c1_prime, c2_prime, c3_prime, x, y, u, v) = pi;

    let c1_computed = (c - g * Scalar::from(a_prime-1)) ; 
    if c1_computed != c1 {
        return 0;
    }
    let c2_computed = g * Scalar::from(a_prime + 1) -c; 
    if c2_computed != c2 {
        return 0;
    }
    let c_double_prime_computed = c1_prime + c2_prime + c3_prime; 
    if c_double_prime_computed != c_double_prime {
        return 0;
    }
    let left1 = c1_prime * Scalar::from(s) + c2_prime + c3_prime; 
    let right = g * x + h * u; 
    if left1 != right {
        return 0;
    }

    let left_side2 = c1_prime + c2_prime * Scalar::from(t) + c3_prime;
    let right_side2 = g * y + h * v; 
    if left_side2 != right_side2 {
        return 0;
    }

    1 

}

pub fn paillier_gen(m_send: u64) -> (BigUint, PublicKey){
    let bit_size = 1024;
    let (pk, sk) =  key_gen(bit_size);
    let m_send = BigUint::from(m_send);
    let ciphertext = encryption(m_send.clone(), &pk);
    (ciphertext,pk)
}

pub fn paillier_add(ciper_1:BigUint, ciper_2:BigUint) -> BigUint{
   let result =  ciper_1 * ciper_2;
   result
}


#[test]
fn test_all() {
    use rand::thread_rng;
    let mut rng = thread_rng();
    let SetUpResult { gsk, gpk } = setup(&mut rng);
    let isk = issue(&gsk, &gpk, &mut rng);
    let sig = sign(&isk, &gpk, &mut rng);
    verify(&sig, &gpk).unwrap();

    assert!(is_signed_member(&isk, &sig, &gsk));
}