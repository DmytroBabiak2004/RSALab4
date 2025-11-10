using System;
using System.IO;
using System.Security.Cryptography;

namespace RSALAb4
{
    public static class RC5Util
    {
        
        private const int W = 32;
        private const int R = 12;
        private const int B = 16;
        private const uint Pw = 0xB7E15163;
        private const uint Qw = 0x9E3779B9;

        private static uint[] KeySchedule(byte[] key)
        {
            int u = W / 8; 
            int c = Math.Max(1, (key.Length + u - 1) / u);
            uint[] L = new uint[c];
            for (int i = key.Length - 1; i >= 0; i--)
            {
                L[i / u] = (L[i / u] << 8) + key[i];
            }
            int t = 2 * (R + 1);
            uint[] S = new uint[t];
            S[0] = Pw;
            for (int i = 1; i < t; i++) S[i] = S[i - 1] + Qw;

            uint A = 0, Bv = 0;
            int iidx = 0, j = 0;
            int n = 3 * Math.Max(t, c);
            for (int s = 0; s < n; s++)
            {
                A = S[iidx] = RotateLeft(S[iidx] + A + Bv, 3);
                Bv = L[j] = RotateLeft(L[j] + A + Bv, (int)(A + Bv));
                iidx = (iidx + 1) % t;
                j = (j + 1) % c;
            }
            return S;
        }

        private static uint RotateLeft(uint x, int y)
        {
            y &= 31;
            return (x << y) | (x >> (32 - y));
        }

        private static uint RotateRight(uint x, int y)
        {
            y &= 31;
            return (x >> y) | (x << (32 - y));
        }

        private static byte[] PadPKCS7(byte[] data, int blockSize)
        {
            int pad = blockSize - (data.Length % blockSize);
            if (pad == 0) pad = blockSize;
            var outb = new byte[data.Length + pad];
            Buffer.BlockCopy(data, 0, outb, 0, data.Length);
            for (int i = data.Length; i < outb.Length; i++) outb[i] = (byte)pad;
            return outb;
        }

        private static byte[] UnpadPKCS7(byte[] data)
        {
            if (data.Length == 0) return data;
            int pad = data[data.Length - 1];
            if (pad <= 0 || pad > 8) return data;
            var outb = new byte[data.Length - pad];
            Buffer.BlockCopy(data, 0, outb, 0, outb.Length);
            return outb;
        }

        public static byte[] EncryptBlock(byte[] block, uint[] S)
        {
            uint A = BitConverter.ToUInt32(block, 0);
            uint B = BitConverter.ToUInt32(block, 4);
            A += S[0];
            B += S[1];
            for (int i = 1; i <= R; i++)
            {
                A = RotateLeft(A ^ B, (int)B) + S[2 * i];
                B = RotateLeft(B ^ A, (int)A) + S[2 * i + 1];
            }
            var outb = new byte[8];
            Buffer.BlockCopy(BitConverter.GetBytes(A), 0, outb, 0, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(B), 0, outb, 4, 4);
            return outb;
        }

        public static byte[] DecryptBlock(byte[] block, uint[] S)
        {
            uint A = BitConverter.ToUInt32(block, 0);
            uint B = BitConverter.ToUInt32(block, 4);
            for (int i = R; i >= 1; i--)
            {
                B = RotateRight(B - S[2 * i + 1], (int)A) ^ A;
                A = RotateRight(A - S[2 * i], (int)B) ^ B;
            }
            B -= S[1];
            A -= S[0];
            var outb = new byte[8];
            Buffer.BlockCopy(BitConverter.GetBytes(A), 0, outb, 0, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(B), 0, outb, 4, 4);
            return outb;
        }

        public static byte[] EncryptCBC(byte[] data, byte[] key, byte[] iv)
        {
            var S = KeySchedule(key);
            int blockSize = 8;
            var padded = PadPKCS7(data, blockSize);
            byte[] prev = new byte[blockSize];
            Buffer.BlockCopy(iv, 0, prev, 0, blockSize);
            using (var ms = new MemoryStream())
            {
                for (int offset = 0; offset < padded.Length; offset += blockSize)
                {
                    var block = new byte[blockSize];
                    Buffer.BlockCopy(padded, offset, block, 0, blockSize);
                    for (int i = 0; i < blockSize; i++) block[i] ^= prev[i];
                    var enc = EncryptBlock(block, S);
                    ms.Write(enc, 0, enc.Length);
                    prev = enc;
                }
                return ms.ToArray();
            }
        }

        public static byte[] DecryptCBC(byte[] cipher, byte[] key, byte[] iv)
        {
            var S = KeySchedule(key);
            int blockSize = 8;
            byte[] prev = new byte[blockSize];
            Buffer.BlockCopy(iv, 0, prev, 0, blockSize);
            using (var ms = new MemoryStream())
            {
                for (int offset = 0; offset < cipher.Length; offset += blockSize)
                {
                    var block = new byte[blockSize];
                    Buffer.BlockCopy(cipher, offset, block, 0, blockSize);
                    var dec = DecryptBlock(block, S);
                    for (int i = 0; i < blockSize; i++) dec[i] ^= prev[i];
                    ms.Write(dec, 0, dec.Length);
                    prev = block;
                }
                var plain = ms.ToArray();
                return UnpadPKCS7(plain);
            }
        }
    }
}
