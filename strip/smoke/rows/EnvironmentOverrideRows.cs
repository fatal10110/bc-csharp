using System;
using System.Reflection;
using System.Runtime.Loader;
using TurboHTTP.SecureProtocol.Org.BouncyCastle.Asn1;
using TurboHTTP.SecureProtocol.Org.BouncyCastle.Crypto;
using TurboHTTP.SecureProtocol.Org.BouncyCastle.Crypto.Encodings;
using TurboHTTP.SecureProtocol.Org.BouncyCastle.Crypto.Parameters;
using TurboHTTP.SecureProtocol.Org.BouncyCastle.Math;
using TurboHTTP.SecureProtocol.Org.BouncyCastle.Utilities;

namespace TurboSmoke
{
    /// <summary>
    /// #85 (E16): an environment variable named like a rewritten Bouncy Castle property has no effect, while the
    /// thread property of the same name still overrides (the positive control that each probe can see the switch).
    /// Rows run one after another, and every row restores the variable it sets.
    /// </summary>
    public sealed class EnvironmentOverrideRows : SmokeRowGroup
    {
        public override string Name => "environment-overrides";

        public override void AddRows(SmokeRows rows)
        {
            rows.Add("pkcs1-not-strict", () => Check(Properties.Pkcs1NotStrict,
                "TurboHTTP.SecureProtocol.Org.BouncyCastle.Pkcs1.NotStrict", AcceptsOversizedPkcs1Block));
            rows.Add("rsa-allow-unsafe-modulus", () => Check(Properties.RsaAllowUnsafeModulus,
                "TurboHTTP.SecureProtocol.Org.BouncyCastle.Rsa.AllowUnsafeModulus", AcceptsSmallFactorModulus));
            rows.Add("asn1-allow-unsafe-integer", () => Check(Properties.Asn1AllowUnsafeInteger,
                "TurboHTTP.SecureProtocol.Org.BouncyCastle.Asn1.AllowUnsafeInteger", AcceptsPaddedInteger));
            rows.Add("pkcs1-legacy-strict", LegacyStrictVariable);
        }

        private static void Check(string property, string rewrittenName, Func<bool> relaxed)
        {
            SmokeAssert.Equal(rewrittenName, property, "property name after the namespace rewrite");
            SmokeAssert.True(!relaxed(), "relaxed without any override");
            WithVariable(property, bool.TrueString, () =>
            {
                SmokeAssert.True(!relaxed(), "the environment variable relaxes the check");
                SmokeAssert.True(Properties.GetProperty(property) == null, "GetProperty reads the environment");
            });
            bool byThread = false;
            Properties.WithThreadProperty(property, bool.TrueString, () => { byThread = relaxed(); });
            SmokeAssert.True(byThread, "the thread property no longer overrides");
        }

        /// <summary>
        /// The legacy "...Pkcs1.Strict" variable is read once, by the static constructor of Pkcs1Encoding, which
        /// earlier rows have already run. A second copy of the DLL in its own load context runs it again.
        /// </summary>
        private static void LegacyStrictVariable()
        {
#pragma warning disable CS0618 // the legacy constant is [Obsolete] upstream; it is inlined, so no constructor runs
            const string Variable = Pkcs1Encoding.StrictLengthEnabledProperty;
#pragma warning restore CS0618
            SmokeAssert.Equal("TurboHTTP.SecureProtocol.Org.BouncyCastle.Pkcs1.Strict", Variable, "legacy variable name");
            WithVariable(Variable, bool.FalseString, () =>
            {
                var context = new AssemblyLoadContext("environment-overrides", isCollectible: true);
                try
                {
                    Type fresh = context.LoadFromAssemblyPath(SmokeContext.TurboBcDll)
                        .GetType(typeof(Pkcs1Encoding).FullName, throwOnError: true);
                    SmokeAssert.True(fresh != typeof(Pkcs1Encoding), "the DLL was not loaded a second time");
                    PropertyInfo strict = fresh.GetProperty("StrictLengthEnabled");
                    SmokeAssert.NotNull(strict, "Pkcs1Encoding.StrictLengthEnabled");
                    SmokeAssert.True((bool)strict.GetValue(null), "the legacy variable turns the strict length off");
                }
                finally
                {
                    context.Unload();
                }
            });
        }

        private static void WithVariable(string name, string value, Action action)
        {
            string previous = Environment.GetEnvironmentVariable(name);
            Environment.SetEnvironmentVariable(name, value);
            try
            {
                SmokeAssert.Equal(value, Environment.GetEnvironmentVariable(name), "variable set for the row");
                action();
            }
            finally
            {
                Environment.SetEnvironmentVariable(name, previous);
            }
        }

        /// <summary>A well-formed type 1 block one byte longer than the engine's output block size.</summary>
        private static bool AcceptsOversizedPkcs1Block()
        {
            var encoding = new Pkcs1Encoding(new OversizedBlockEngine());
            encoding.Init(false, new RsaKeyParameters(false, new BigInteger(KatModulus, 16), BigInteger.ValueOf(65537)));
            try
            {
                return encoding.ProcessBlock(new byte[1], 0, 1).Length > 0;
            }
            catch (InvalidCipherTextException e)
            {
                SmokeAssert.Equal("block incorrect size", e.Message, "rejection of the oversized block");
                return false;
            }
        }

        private static bool AcceptsSmallFactorModulus()
        {
            BigInteger modulus = new BigInteger(KatModulus, 16).Multiply(BigInteger.Three);
            try
            {
                return new RsaKeyParameters(false, modulus, BigInteger.ValueOf(65537)).Modulus.Equals(modulus);
            }
            catch (ArgumentException e)
            {
                SmokeAssert.True(e.Message.Contains("small prime factor"), "rejection of 3 * n: " + e.Message);
                return false;
            }
        }

        private static bool AcceptsPaddedInteger()
        {
            try
            {
                // INTEGER 1 with a redundant leading zero octet (X.690 8.3.2 forbids it).
                return new DerInteger(new byte[] { 0x00, 0x01 }).HasValue(1);
            }
            catch (ArgumentException e)
            {
                SmokeAssert.True(e.Message.Contains("malformed integer"), "rejection of 02 02 00 01: " + e.Message);
                return false;
            }
        }

        // The RSASSA-PSS example 1 modulus of KatRsaRows.
        private const string KatModulus =
            "a56e4a0e701017589a5187dc7ea841d156f2ec0e36ad52a44dfeb1e61f7ad991"
            + "d8c51056ffedb162b4c0f283a12a88a394dff526ab7291cbb307ceabfce0b1df"
            + "d5cd9508096d5b2b8b6df5d671ef6377c0921cb23c270a70e2598e6ff89d19f1"
            + "05acc2d3f0cb35f29280e1386b6f64c4ef22e1e1f20d0ce8cffb2249bd9a2137";

        /// <summary>Stands in for a raw RSA operation whose result kept one byte more than a PKCS#1 block has.</summary>
        private sealed class OversizedBlockEngine : IAsymmetricBlockCipher
        {
            private const int BlockSize = 32;

            public string AlgorithmName => "oversized";
            public void Init(bool forEncryption, ICipherParameters parameters) { }
            public int GetInputBlockSize() => BlockSize;
            public int GetOutputBlockSize() => BlockSize;

            public byte[] ProcessBlock(byte[] inBuf, int inOff, int inLen)
            {
                var block = new byte[BlockSize + 1];
                Array.Fill(block, (byte)0xFF);
                block[0] = 0x01;
                block[BlockSize - 1] = 0x00;
                block[BlockSize] = 0x2A;
                return block;
            }
        }
    }
}
