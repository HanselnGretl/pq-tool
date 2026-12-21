use std::num::NonZeroU32;
use std::process;

use pgp::composed::{
    ArmorOptions, EncryptionCaps, KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder,
};
use pgp::crypto::{aead::AeadAlgorithm, hash::HashAlgorithm, sym::SymmetricKeyAlgorithm};
use pgp::packet::{Subpacket, SubpacketData};
use pgp::types::{ExpirationDuration, KeyVersion, Password};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut expire_secs: u32 = 0;
    let mut pw_file: Option<String> = None;
    let mut userid: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--expire-seconds" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("Missing value for --expire-seconds");
                    process::exit(2);
                }
                expire_secs = args[i].parse().unwrap_or_else(|e| {
                    eprintln!("Invalid --expire-seconds: {e}");
                    process::exit(2);
                });
            }
            "--with-key-password" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("Missing value for --with-key-password");
                    process::exit(2);
                }
                pw_file = Some(args[i].clone());
            }
            arg if !arg.starts_with('-') && userid.is_none() => {
                userid = Some(arg.to_string());
            }
            other => {
                eprintln!("Unknown argument: {other}");
                process::exit(2);
            }
        }
        i += 1;
    }

    let userid = userid.unwrap_or_else(|| {
        eprintln!("Usage: rpgp-keygen [--expire-seconds N] [--with-key-password FILE] <USERID>");
        process::exit(2);
    });

    let password: Option<Password> = pw_file.map(|path| {
        let s = std::fs::read_to_string(&path).unwrap_or_else(|e| {
            eprintln!("Failed to read password file {path}: {e}");
            process::exit(1);
        });
        Password::from(s.trim_end_matches(&['\r', '\n'][..]).to_string())
    });

    let mut rng = rand::rng();

    let subkey = SubkeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::MlKem768X25519)
        .can_encrypt(EncryptionCaps::All)
        .build()
        .expect("subkey params");

    let mut key_params = SecretKeyParamsBuilder::default();
    key_params
        .version(KeyVersion::V6)
        .key_type(KeyType::MlDsa65Ed25519)
        .can_certify(true)
        .can_sign(true)
        .feature_seipd_v2(true)
        .preferred_symmetric_algorithms(
            [
                SymmetricKeyAlgorithm::AES256,
                SymmetricKeyAlgorithm::AES192,
                SymmetricKeyAlgorithm::AES128,
            ][..]
                .into(),
        )
        .preferred_hash_algorithms(
            [
                HashAlgorithm::Sha512,
                HashAlgorithm::Sha3_512,
                HashAlgorithm::Sha384,
                HashAlgorithm::Sha256,
                HashAlgorithm::Sha3_256,
            ][..]
                .into(),
        )
        .preferred_compression_algorithms([][..].into())
        .preferred_aead_algorithms(
            [
                (SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Ocb),
                (SymmetricKeyAlgorithm::AES192, AeadAlgorithm::Ocb),
                (SymmetricKeyAlgorithm::AES128, AeadAlgorithm::Ocb),
                (SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Eax),
                (SymmetricKeyAlgorithm::AES192, AeadAlgorithm::Eax),
                (SymmetricKeyAlgorithm::AES128, AeadAlgorithm::Eax),
            ][..]
                .into(),
        )
        .primary_user_id(userid)
        .subkeys(vec![subkey]);

    let params = key_params.build().expect("secret key params");
    let mut ssk = params.generate(&mut rng).expect("generate key");

    if let Some(nz) = NonZeroU32::new(expire_secs) {
        let exp = ExpirationDuration::from_secs(nz);
        let empty_pw = Password::empty();

        if let Some(dks) = ssk.details.direct_signatures.first_mut() {
            let mut cfg = dks.config().expect("direct sig config").clone();
            cfg.hashed_subpackets
                .push(Subpacket::regular(SubpacketData::KeyExpirationTime(exp)).expect("subpacket"));
            *dks = cfg
                .sign_key(&ssk.primary_key, &empty_pw, ssk.primary_key.public_key())
                .expect("re-sign direct key sig");
        }

        for sub in &mut ssk.secret_subkeys {
            if let Some(bsig) = sub.signatures.first_mut() {
                let mut cfg = bsig.config().expect("subkey sig config").clone();
                cfg.hashed_subpackets.push(
                    Subpacket::regular(SubpacketData::KeyExpirationTime(exp)).expect("subpacket"),
                );
                *bsig = cfg
                    .sign_subkey_binding(
                        &ssk.primary_key,
                        ssk.primary_key.public_key(),
                        &empty_pw,
                        sub.key.public_key(),
                    )
                    .expect("re-sign subkey binding");
            }
        }
    }

    if let Some(ref pw) = password {
        ssk.primary_key
            .set_password(&mut rng, pw)
            .expect("set primary password");
        for sub in &mut ssk.secret_subkeys {
            sub.key
                .set_password(&mut rng, pw)
                .expect("set subkey password");
        }
    }

    let armored = ssk
        .to_armored_string(ArmorOptions::default())
        .expect("armor secret key");
    print!("{armored}");
}
