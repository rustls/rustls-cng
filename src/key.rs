//! CNG key wrapper

use std::{os::raw::c_void, ptr, str::FromStr, sync::Arc};

use windows_sys::{Win32::Security::Cryptography::*, core::PCWSTR};

use crate::{Result, cert::CertContext, error::CngError, secret_utf16z};

/// Algorithm group of the CNG private key
#[derive(Debug, Clone, Copy, Eq, PartialEq, PartialOrd)]
pub enum AlgorithmGroup {
    Rsa,
    Ecdsa,
    Ecdh,
}

impl FromStr for AlgorithmGroup {
    type Err = CngError;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "RSA" => Ok(Self::Rsa),
            "ECDSA" => Ok(Self::Ecdsa),
            "ECDH" => Ok(Self::Ecdh),
            _ => Err(CngError::UnsupportedKeyAlgorithmGroup),
        }
    }
}

/// Signature padding. Used with RSA keys.
#[derive(Debug, Clone, Copy, Eq, PartialEq, PartialOrd)]
pub enum SignaturePadding {
    None,
    Pkcs1,
    Pss,
}

#[derive(Debug)]
enum InnerKey {
    Owned(NCRYPT_KEY_HANDLE),
    Borrowed(NCRYPT_KEY_HANDLE),
    /// The handle is owned by the certificate context, which must be kept alive while the key is in use
    CertOwned(NCRYPT_KEY_HANDLE, #[allow(dead_code)] CertContext),
}

impl InnerKey {
    fn inner(&self) -> NCRYPT_KEY_HANDLE {
        match self {
            Self::Owned(handle) => *handle,
            Self::Borrowed(handle) => *handle,
            Self::CertOwned(handle, _) => *handle,
        }
    }
}

impl Drop for InnerKey {
    fn drop(&mut self) {
        match self {
            Self::Owned(handle) => unsafe {
                let _ = NCryptFreeObject(*handle);
            },
            Self::Borrowed(_) | Self::CertOwned(..) => {}
        }
    }
}

/// CNG private key wrapper
#[derive(Clone, Debug)]
pub struct NCryptKey {
    inner: Arc<InnerKey>,
    silent: bool,
}

impl NCryptKey {
    /// Create an owned instance which frees the underlying handle automatically
    ///
    /// # Safety
    ///
    /// `handle` must be a valid CNG key handle which is not freed by anything else.
    pub unsafe fn new_owned(handle: NCRYPT_KEY_HANDLE) -> Self {
        NCryptKey {
            inner: Arc::new(InnerKey::Owned(handle)),
            silent: true,
        }
    }

    /// Create a borrowed instance which doesn't free the key handle
    ///
    /// # Safety
    ///
    /// `handle` must be a valid CNG key handle which outlives the returned instance and all its clones.
    pub unsafe fn new_borrowed(handle: NCRYPT_KEY_HANDLE) -> Self {
        NCryptKey {
            inner: Arc::new(InnerKey::Borrowed(handle)),
            silent: true,
        }
    }

    /// Create an instance for a handle which is freed together with the given certificate context
    pub(crate) fn new_cert_owned(handle: NCRYPT_KEY_HANDLE, context: CertContext) -> Self {
        NCryptKey {
            inner: Arc::new(InnerKey::CertOwned(handle, context)),
            silent: true,
        }
    }

    /// Return an inner CNG key handle
    pub fn inner(&self) -> NCRYPT_KEY_HANDLE {
        self.inner.inner()
    }

    fn get_string_property(&self, property: PCWSTR) -> Result<String> {
        let mut result: u32 = 0;
        unsafe {
            CngError::from_hresult(NCryptGetProperty(
                self.inner(),
                property,
                ptr::null_mut(),
                0,
                &mut result,
                NCRYPT_FLAGS::default(),
            ))?;

            // CNG reports the size in bytes; allocate u16s so the buffer is 2-byte aligned.
            let mut prop_value = vec![0u16; (result as usize).div_ceil(2)];

            CngError::from_hresult(NCryptGetProperty(
                self.inner(),
                property,
                prop_value.as_mut_ptr().cast(),
                (prop_value.len() * 2) as u32,
                &mut result,
                NCRYPT_FLAGS::default(),
            ))?;

            // result is the number of bytes actually written; drop the trailing NUL if present.
            let mut len = result as usize / 2;
            if prop_value.get(len.wrapping_sub(1)) == Some(&0) {
                len -= 1;
            }

            Ok(String::from_utf16_lossy(&prop_value[..len]))
        }
    }

    /// Return a number of bits in the key material
    pub fn bits(&self) -> Result<u32> {
        let mut bits = [0u8; 4];
        let mut result: u32 = 0;
        unsafe {
            CngError::from_hresult(NCryptGetProperty(
                self.inner(),
                NCRYPT_LENGTH_PROPERTY,
                bits.as_mut_ptr(),
                4,
                &mut result,
                NCRYPT_FLAGS::default(),
            ))?;

            Ok(u32::from_ne_bytes(bits))
        }
    }

    /// Return algorithm group of the key
    pub fn algorithm_group(&self) -> Result<AlgorithmGroup> {
        self.get_string_property(NCRYPT_ALGORITHM_GROUP_PROPERTY)?.parse()
    }

    /// Return algorithm name of the key
    pub fn algorithm(&self) -> Result<String> {
        self.get_string_property(NCRYPT_ALGORITHM_PROPERTY)
    }

    /// Return the ECC curve name of the key, such as `nistP256`.
    /// Not every key storage provider supports this property, and it is only defined for ECC keys.
    pub fn ecc_curve_name(&self) -> Result<String> {
        self.get_string_property(NCRYPT_ECC_CURVE_NAME_PROPERTY)
    }

    /// Return the DER-encoded SubjectPublicKeyInfo structure of this key
    pub fn public_key_info(&self) -> Result<Vec<u8>> {
        unsafe {
            // Export the public key as a CERT_PUBLIC_KEY_INFO structure.
            let mut info_len = 0u32;
            if CryptExportPublicKeyInfo(
                self.inner(),
                CERT_NCRYPT_KEY_SPEC,
                X509_ASN_ENCODING,
                ptr::null_mut(),
                &mut info_len,
            ) == 0
            {
                return Err(CngError::from_win32_error());
            }

            // The structure contains pointers, so the buffer must be pointer-aligned.
            let mut info_buf = vec![0usize; (info_len as usize).div_ceil(size_of::<usize>())];
            if CryptExportPublicKeyInfo(
                self.inner(),
                CERT_NCRYPT_KEY_SPEC,
                X509_ASN_ENCODING,
                info_buf.as_mut_ptr().cast(),
                &mut info_len,
            ) == 0
            {
                return Err(CngError::from_win32_error());
            }

            // Encode CERT_PUBLIC_KEY_INFO into the DER SubjectPublicKeyInfo.
            let info_ptr = info_buf.as_ptr().cast();
            let mut der_len = 0u32;
            if CryptEncodeObjectEx(
                X509_ASN_ENCODING,
                X509_PUBLIC_KEY_INFO,
                info_ptr,
                0,
                ptr::null(),
                ptr::null_mut(),
                &mut der_len,
            ) == 0
            {
                return Err(CngError::from_win32_error());
            }

            let mut der = vec![0u8; der_len as usize];
            if CryptEncodeObjectEx(
                X509_ASN_ENCODING,
                X509_PUBLIC_KEY_INFO,
                info_ptr,
                0,
                ptr::null(),
                der.as_mut_ptr().cast(),
                &mut der_len,
            ) == 0
            {
                return Err(CngError::from_win32_error());
            }

            der.truncate(der_len as usize);
            Ok(der)
        }
    }

    /// Set a pin code for hardware tokens
    pub fn set_pin(&self, pin: &str) -> Result<()> {
        let pin_val = secret_utf16z(pin);

        let result = unsafe {
            NCryptSetProperty(
                self.inner(),
                NCRYPT_PIN_PROPERTY,
                pin_val.as_ptr().cast(),
                (pin_val.len() * 2) as u32,
                NCRYPT_FLAGS::default(),
            )
        };

        CngError::from_hresult(result)
    }

    /// Enable or disable silent key operations without prompting the user. The default value is 'true'.
    pub fn set_silent(&mut self, silent: bool) {
        self.silent = silent;
    }

    /// Sign a given digest with this key. The `hash` slice must be 32, 48, or 64 bytes long.
    pub fn sign(&self, hash: &[u8], padding: SignaturePadding) -> Result<Vec<u8>> {
        let hash_alg = match hash.len() {
            32 => BCRYPT_SHA256_ALGORITHM,
            48 => BCRYPT_SHA384_ALGORITHM,
            64 => BCRYPT_SHA512_ALGORITHM,
            _ => return Err(CngError::InvalidHashLength),
        };

        let pkcs1;
        let pss;

        let (info, flag) = match padding {
            SignaturePadding::Pkcs1 => {
                pkcs1 = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: hash_alg };
                (&pkcs1 as *const _ as *const c_void, BCRYPT_PAD_PKCS1)
            }
            SignaturePadding::Pss => {
                pss = BCRYPT_PSS_PADDING_INFO {
                    pszAlgId: hash_alg,
                    cbSalt: hash.len() as u32,
                };
                (&pss as *const _ as *const c_void, BCRYPT_PAD_PSS)
            }
            SignaturePadding::None => (ptr::null(), NCRYPT_FLAGS::default()),
        };

        let mut result = 0;
        let dwflags = flag | if self.silent { NCRYPT_SILENT_FLAG } else { 0 };

        unsafe {
            CngError::from_hresult(NCryptSignHash(
                self.inner(),
                info,
                hash.as_ptr(),
                hash.len() as u32,
                ptr::null_mut(),
                0,
                &mut result,
                dwflags,
            ))?;

            let mut signature = vec![0u8; result as usize];

            CngError::from_hresult(NCryptSignHash(
                self.inner(),
                info,
                hash.as_ptr(),
                hash.len() as u32,
                signature.as_mut_ptr(),
                signature.len() as u32,
                &mut result,
                dwflags,
            ))?;

            // The first call may overestimate the size; keep only the bytes actually written.
            signature.truncate(result as usize);
            Ok(signature)
        }
    }
}
