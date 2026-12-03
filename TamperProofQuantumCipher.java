import org.bouncycastle.jcajce.spec.KTSParameterSpec;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class TamperProofQuantumCipher {

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private static final int GCM_IV_LENGTH = 12;   // 96-bit standard GCM nonce
    private static final int GCM_TAG_LENGTH = 128; // 128-bit authentication tag

    private final List<KeyStep> progressionLadder = new ArrayList<>();

    public static class KeyStep {
        public final int stepIndex;
        public final BigInteger sequenceValue;
        public final long bitWidth;

        public KeyStep(int stepIndex, BigInteger sequenceValue, long bitWidth) {
            this.stepIndex = stepIndex;
            this.sequenceValue = sequenceValue;
            this.bitWidth = bitWidth;
        }
    }

    /**
     * Self-contained tamper-proof encrypted packet.
     */
    public static class EncryptedPacket {
        public final int stepIndex;
        public final BigInteger sequenceValue;
        public final long syncBlockHeight;
        public final byte[] iv;
        public final byte[] ciphertextWithGcmTag;
        public final byte[] hmacSignature;

        public EncryptedPacket(int stepIndex, BigInteger sequenceValue, long syncBlockHeight,
                               byte[] iv, byte[] ciphertextWithGcmTag, byte[] hmacSignature) {
            this.stepIndex = stepIndex;
            this.sequenceValue = sequenceValue;
            this.syncBlockHeight = syncBlockHeight;
            this.iv = iv;
            this.ciphertextWithGcmTag = ciphertextWithGcmTag;
            this.hmacSignature = hmacSignature;
        }
    }

    public TamperProofQuantumCipher() {
        initializeBaseSequence();
    }

    private void initializeBaseSequence() {
        long[] initialSeq = {1, 2, 3, 5, 7, 11, 14, 22, 38};
        for (int i = 0; i < initialSeq.length; i++) {
            progressionLadder.add(new KeyStep(i + 1, BigInteger.valueOf(initialSeq[i]), 1L << i));
        }
        BigInteger prevSeq = BigInteger.valueOf(38);
        for (int step = 10; step <= 11; step++) {
            BigInteger currentSeq = prevSeq.add(BigInteger.TWO.pow(step - 3));
            progressionLadder.add(new KeyStep(step, currentSeq, 1L << (step - 1)));
            prevSeq = currentSeq;
        }
    }

    public KeyStep getStepConfiguration(int stepNumber) {
        if (stepNumber <= progressionLadder.size()) {
            return progressionLadder.get(stepNumber - 1);
        }
        KeyStep lastBase = progressionLadder.get(progressionLadder.size() - 1);
        BigInteger currentSeq = lastBase.sequenceValue;
        long currentBits = 1024L;

        for (int s = progressionLadder.size() + 1; s <= stepNumber; s++) {
            currentSeq = currentSeq.add(BigInteger.TWO.pow(Math.min(s - 3, 62)));
            currentBits += 1024L; // Scales 1K, 2K, 3K...
        }
        return new KeyStep(stepNumber, currentSeq, currentBits);
    }

    /**
     * Derives an independent 256-bit AES key and 256-bit HMAC key from your
     * ML-KEM quantum root secret + custom sequence value + block height.
     */
    private byte[][] deriveSplitKeys(KeyStep step, byte[] mlKemRootSecret, long blockHeight) throws Exception {
        MessageDigest sha512 = MessageDigest.getInstance("SHA-512");
        sha512.update(mlKemRootSecret);
        sha512.update(step.sequenceValue.toByteArray());
        sha512.update(ByteBuffer.allocate(8).putLong(blockHeight).array());
        sha512.update(ByteBuffer.allocate(8).putLong(step.bitWidth).array());

        byte[] fullDigest = sha512.digest(); // 64 bytes (512 bits)
        byte[] aesKey = Arrays.copyOfRange(fullDigest, 0, 32);  // First 256 bits -> AES-256-GCM
        byte[] hmacKey = Arrays.copyOfRange(fullDigest, 32, 64); // Last 256 bits  -> HMAC-SHA512
        return new byte[][]{aesKey, hmacKey};
    }

    /**
     * Encrypts plaintext with AES-256-GCM (binding metadata via AAD) and signs with HMAC-SHA512.
     */
    public EncryptedPacket encryptAndAuthenticate(byte[] plaintext, KeyStep step,
                                                    byte[] mlKemRootSecret, long blockHeight) throws Exception {
        byte[][] keys = deriveSplitKeys(step, mlKemRootSecret, blockHeight);
        SecretKeySpec aesKeySpec = new SecretKeySpec(keys[0], "AES");
        SecretKeySpec hmacKeySpec = new SecretKeySpec(keys[1], "HmacSHA512");

        // 1. Generate a fresh 96-bit cryptographically secure random IV
        byte[] iv = new byte[GCM_IV_LENGTH];
        new SecureRandom().nextBytes(iv);

        // 2. Bind Step Index, Sequence Number, and Block Height as Authenticated Metadata (AAD)
        byte[] aad = buildAuthenticatedHeader(step, blockHeight);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, aesKeySpec, new GCMParameterSpec(GCM_TAG_LENGTH, iv));
        cipher.updateAAD(aad);
        byte[] ciphertextWithTag = cipher.doFinal(plaintext);

        // 3. Compute Encrypt-then-MAC HMAC-SHA512 over Header + IV + Ciphertext
        byte[] hmacTag = computeHmac(hmacKeySpec, aad, iv, ciphertextWithTag);

        return new EncryptedPacket(step.stepIndex, step.sequenceValue, blockHeight, iv, ciphertextWithTag, hmacTag);
    }

    /**
     * Verifies HMAC-SHA512 in constant time and decrypts AES-256-GCM.
     * Immediately throws SecurityException or AEADBadTagException if ANY bit was modified.
     */
    public byte[] verifyAndDecrypt(EncryptedPacket packet, byte[] mlKemRootSecret) throws Exception {
        KeyStep step = getStepConfiguration(packet.stepIndex);
        if (!step.sequenceValue.equals(packet.sequenceValue)) {
            throw new SecurityException("TAMPER ALERT: Sequence number mismatch!");
        }

        byte[][] keys = deriveSplitKeys(step, mlKemRootSecret, packet.syncBlockHeight);
        SecretKeySpec aesKeySpec = new SecretKeySpec(keys[0], "AES");
        SecretKeySpec hmacKeySpec = new SecretKeySpec(keys[1], "HmacSHA512");

        byte[] aad = buildAuthenticatedHeader(step, packet.syncBlockHeight);

        // 1. Verify HMAC signature BEFORE attempting decryption (Constant-Time Comparison)
        byte[] expectedHmac = computeHmac(hmacKeySpec, aad, packet.iv, packet.ciphertextWithGcmTag);
        if (!MessageDigest.isEqual(expectedHmac, packet.hmacSignature)) {
            throw new SecurityException("TAMPER ALERT: HMAC-SHA512 signature verification failed!");
        }

        // 2. Decrypt and verify AES-GCM 128-bit authentication tag
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, aesKeySpec, new GCMParameterSpec(GCM_TAG_LENGTH, packet.iv));
        cipher.updateAAD(aad);

        return cipher.doFinal(packet.ciphertextWithGcmTag);
    }

    private byte[] buildAuthenticatedHeader(KeyStep step, long blockHeight) {
        byte[] seqBytes = step.sequenceValue.toByteArray();
        ByteBuffer buffer = ByteBuffer.allocate(4 + 8 + 8 + seqBytes.length);
        buffer.putInt(step.stepIndex);
        buffer.putLong(step.bitWidth);
        buffer.putLong(blockHeight);
        buffer.put(seqBytes);
        return buffer.array();
    }

    private byte[] computeHmac(SecretKeySpec hmacKey, byte[] aad, byte[] iv, byte[] ciphertext) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA512");
        mac.init(hmacKey);
        mac.update(aad);
        mac.update(iv);
        mac.update(ciphertext);
        return mac.doFinal();
    }

    public static void main(String[] args) throws Exception {
        TamperProofQuantumCipher engine = new TamperProofQuantumCipher();

        // 1. ML-KEM-1024 Quantum Handshake
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM", "BC");
        kpg.initialize(MLKEMParameterSpec.ml_kem_1024, new SecureRandom());
        KeyPair receiverKeys = kpg.generateKeyPair();

        KEM kem = KEM.getInstance("ML-KEM", "BC");
        KTSParameterSpec ktsSpec = new KTSParameterSpec.Builder("AES", 256).build();
        KEM.Encapsulated enc = kem.newEncapsulator(receiverKeys.getPublic(), ktsSpec, new SecureRandom()).encapsulate();
        byte[] senderSecret = enc.key().getEncoded();
        byte[] receiverSecret = kem.newDecapsulator(receiverKeys.getPrivate(), ktsSpec)
                                   .decapsulate(enc.encapsulation()).getEncoded();

        // 2. Encrypt message at Step 10 (Sequence = 70 -> 512-bit tier) anchored to Block #928450
        KeyStep step10 = engine.getStepConfiguration(10);
        String secretMessage = "Transfer 2.5 BTC to Vault Cold Storage #4";
        EncryptedPacket packet = engine.encryptAndAuthenticate(
                secretMessage.getBytes(StandardCharsets.UTF_8), step10, senderSecret, 928450L
        );

        // 3. Normal Decryption (Succeeds)
        byte[] decrypted = engine.verifyAndDecrypt(packet, receiverSecret);
        System.out.println("Decrypted Valid Message : " + new String(decrypted, StandardCharsets.UTF_8));

