/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android.crypto;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * AES-256-GCM with a non-exportable Android Keystore key. Framing:
 * [1 byte IV length][IV][GCM ciphertext+tag]. Called from native code
 * (pmaf/core/crypto/keystore.cc); never log plaintext or key material.
 */
public final class KeystoreBridge {
  private static final String KEYSTORE = "AndroidKeyStore";
  private static final String KEY_ALIAS = "pmaf_master_key_v1";
  private static final String TRANSFORMATION = "AES/GCM/NoPadding";
  private static final int TAG_BITS = 128;

  private KeystoreBridge() {}

  public static byte[] encryptBytes(byte[] plaintext) {
    try {
      Cipher cipher = Cipher.getInstance(TRANSFORMATION);
      cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey());
      byte[] ciphertext = cipher.doFinal(plaintext);
      byte[] iv = cipher.getIV();
      if (iv == null || iv.length > 255) {
        return null;
      }
      byte[] framed = new byte[1 + iv.length + ciphertext.length];
      framed[0] = (byte) iv.length;
      System.arraycopy(iv, 0, framed, 1, iv.length);
      System.arraycopy(ciphertext, 0, framed, 1 + iv.length, ciphertext.length);
      return framed;
    } catch (Exception e) {
      return null;
    }
  }

  public static byte[] decryptBytes(byte[] framed) {
    if (framed == null || framed.length < 2) {
      return null;
    }
    try {
      int ivLength = framed[0] & 0xFF;
      if (ivLength == 0 || 1 + ivLength >= framed.length) {
        return null;
      }
      byte[] iv = Arrays.copyOfRange(framed, 1, 1 + ivLength);
      byte[] ciphertext = Arrays.copyOfRange(framed, 1 + ivLength, framed.length);
      Cipher cipher = Cipher.getInstance(TRANSFORMATION);
      cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(),
              new GCMParameterSpec(TAG_BITS, iv));
      return cipher.doFinal(ciphertext);
    } catch (Exception e) {
      return null;
    }
  }

  private static SecretKey getOrCreateKey()
      throws GeneralSecurityException, IOException {
    KeyStore keyStore = KeyStore.getInstance(KEYSTORE);
    keyStore.load(null);
    KeyStore.Entry entry = keyStore.getEntry(KEY_ALIAS, null);
    if (entry instanceof KeyStore.SecretKeyEntry) {
      return ((KeyStore.SecretKeyEntry) entry).getSecretKey();
    }
    KeyGenerator keyGenerator =
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE);
    keyGenerator.init(new KeyGenParameterSpec.Builder(
                              KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT
                                      | KeyProperties.PURPOSE_DECRYPT)
                              .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                              .setEncryptionPaddings(
                                      KeyProperties.ENCRYPTION_PADDING_NONE)
                              .setKeySize(256)
                              .build());
    return keyGenerator.generateKey();
  }
}
