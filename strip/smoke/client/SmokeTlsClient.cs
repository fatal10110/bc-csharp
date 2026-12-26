using System;
using System.Collections.Generic;
using TurboHTTP.SecureProtocol.Org.BouncyCastle.Tls;
using TurboHTTP.SecureProtocol.Org.BouncyCastle.Tls.Crypto;

namespace TurboSmoke
{
    /// <summary>
    /// Mirror of turboHTTP's TurboTlsClient (strip/roots/TurboTlsClient.cs at ROOTS_SHA, internal sealed there):
    /// the same ALPN extension and GetSniServerNames SNI, TLS 1.3 + 1.2, the same explicit cipher-suite list through
    /// TlsUtilities.GetSupportedCipherSuites, the same rejection of an ALPN selection it did not offer, and the same
    /// negotiated-result capture. Client-side files use the rewritten namespaces only (TurboBC.x.dll); keep this file
    /// C# 9 like the consumer.
    /// </summary>
    /// <remarks>
    /// Every difference in behaviour or visibility from TurboTlsClient (#81):
    /// <list type="bullet">
    /// <item>GetAuthentication: injected. Decision A keeps chain validation outside BC, so the harness pins its test
    /// certificate (<see cref="SmokeTlsAuthentication"/>).</item>
    /// <item>GetHandshakeTimeoutMillis: overridden here (30000 ms, plan section 5 step 5; adjustable for the timeout
    /// rows), not in the consumer, whose provider owns the handshake deadline: the engine checks this value only in
    /// blocking mode, and the consumer drives it non-blocking.</item>
    /// <item><see cref="RejectUnofferedAlpn"/>: turns the ALPN check off, so a row can record what the engine does
    /// without it. The consumer's check is always on.</item>
    /// <item>GetSniServerNames: the ASCII host name as given; the consumer also converts it to the A-label
    /// (TlsHostName, turboHTTP code). The harness only uses ASCII host names.</item>
    /// <item>RequiresCloseNotify (true), GetCertificateStatusRequest and GetMultiCertStatusRequest (null): the
    /// consumer overrides them with the values the stripped library already defaults to. They stay inherited here, so
    /// the truncation and ClientHello rows check the library's defaults.</item>
    /// <item>This class is public and has public members, for the rows.</item>
    /// </list>
    /// </remarks>
    public sealed class SmokeTlsClient : DefaultTlsClient
    {
        public const int DefaultHandshakeTimeoutMillis = 30000;

        /// <summary>TurboTlsClient.OfferedCipherSuites at ROOTS_SHA, in order.</summary>
        public static readonly int[] OfferedCipherSuites =
        {
            CipherSuite.TLS_CHACHA20_POLY1305_SHA256,
            CipherSuite.TLS_AES_128_GCM_SHA256,
            CipherSuite.TLS_AES_256_GCM_SHA384,
            CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        };

        private readonly string _targetHost;
        private readonly string[] _alpnProtocols;
        private readonly TlsAuthentication _authentication;

        public SmokeTlsClient(TlsCrypto crypto, string targetHost, string[] alpnProtocols,
            TlsAuthentication authentication)
            : base(crypto)
        {
            _targetHost = targetHost ?? throw new ArgumentNullException(nameof(targetHost));
            _alpnProtocols = alpnProtocols ?? Array.Empty<string>();
            _authentication = authentication ?? throw new ArgumentNullException(nameof(authentication));
        }

        /// <summary>ALPN protocol negotiated by the server, or null if no match.</summary>
        public string NegotiatedAlpn { get; private set; }

        /// <summary>TLS version negotiated ("1.2", "1.3").</summary>
        public string NegotiatedVersion { get; private set; }

        /// <summary>Cipher suite negotiated, "0xXXXX".</summary>
        public string NegotiatedCipherSuite { get; private set; }

        /// <summary>What <see cref="GetHandshakeTimeoutMillis"/> returns; 30000 unless a row changes it.</summary>
        public int HandshakeTimeoutMillis { get; set; } = DefaultHandshakeTimeoutMillis;

        /// <summary>Whether an ALPN selection outside the offer fails the handshake, as in the consumer; false only in
        /// the rows that record the engine's own behaviour.</summary>
        public bool RejectUnofferedAlpn { get; set; } = true;

        public override TlsAuthentication GetAuthentication()
        {
            return _authentication;
        }

        public override int GetHandshakeTimeoutMillis()
        {
            return HandshakeTimeoutMillis;
        }

        public override IDictionary<int, byte[]> GetClientExtensions()
        {
            var extensions = base.GetClientExtensions() ?? new Dictionary<int, byte[]>();

            if (_alpnProtocols.Length > 0)
            {
                var protocols = new List<ProtocolName>();
                foreach (var protocol in _alpnProtocols)
                {
                    protocols.Add(ProtocolName.AsUtf8Encoding(protocol));
                }

                TlsExtensionsUtilities.AddAlpnExtensionClient(extensions, protocols);
            }

            // SNI: added by the base implementation from GetSniServerNames(), as in the consumer.
            return extensions;
        }

        /// <summary>
        /// RFC 6066 section 3, the consumer's GetSniServerNames: the ASCII host name, and no server_name for an IP
        /// literal (the consumer also converts to the A-label; the harness only uses ASCII host names).
        /// </summary>
        protected override IList<ServerName> GetSniServerNames()
        {
            if (System.Net.IPAddress.TryParse(_targetHost, out _))
            {
                return null;
            }
            return new List<ServerName>
            {
                new ServerName(NameType.host_name, System.Text.Encoding.ASCII.GetBytes(_targetHost))
            };
        }

        /// <summary>
        /// The consumer's check, RFC 7301 section 3.2: the server selects from the offered protocols. The engine has
        /// recorded the selection before this call; one outside the offer fails the handshake here, at the ServerHello
        /// (TLS 1.2) or EncryptedExtensions (TLS 1.3), with a fatal illegal_parameter alert.
        /// </summary>
        public override void ProcessServerExtensions(IDictionary<int, byte[]> serverExtensions)
        {
            base.ProcessServerExtensions(serverExtensions);
            EnsureOfferedProtocol();
        }

        // Same condition, alert and detail text as TurboTlsClient.EnsureOfferedProtocol.
        private void EnsureOfferedProtocol()
        {
            var selected = m_context?.SecurityParameters?.ApplicationProtocol;
            if (selected == null || !RejectUnofferedAlpn)
            {
                return;
            }

            foreach (var protocol in _alpnProtocols)
            {
                if (selected.Equals(ProtocolName.AsUtf8Encoding(protocol)))
                {
                    return;
                }
            }

            throw new TlsFatalAlert(
                AlertDescription.illegal_parameter,
                "server selected application protocol '" + selected.GetUtf8Decoding() +
                "', which the client did not offer (RFC 7301 section 3.2)");
        }

        public override void NotifyHandshakeComplete()
        {
            // As in the consumer: the engine calls ProcessServerExtensions only when the client sent extensions.
            EnsureOfferedProtocol();

            base.NotifyHandshakeComplete();

            var context = m_context;
            if (context != null)
            {
                NegotiatedVersion = FormatTlsVersion(context.ServerVersion);

                var securityParams = context.SecurityParameters;
                if (securityParams != null)
                {
                    var alpnProtocol = securityParams.ApplicationProtocol;
                    if (alpnProtocol != null)
                    {
                        NegotiatedAlpn = alpnProtocol.GetUtf8Decoding();
                    }

                    NegotiatedCipherSuite = $"0x{securityParams.CipherSuite:X4}";
                }
            }
        }

        private static string FormatTlsVersion(ProtocolVersion version)
        {
            if (version == null)
            {
                return "Unknown";
            }
            if (version.Equals(ProtocolVersion.TLSv12))
            {
                return "1.2";
            }
            if (version.Equals(ProtocolVersion.TLSv13))
            {
                return "1.3";
            }
            return version.ToString();
        }

        protected override ProtocolVersion[] GetSupportedVersions()
        {
            return new[]
            {
                ProtocolVersion.TLSv13,
                ProtocolVersion.TLSv12
            };
        }

        /// <summary>The consumer's explicit list (TurboTlsClient.OfferedCipherSuites: TLS 1.3 AEAD suites, then TLS 1.2
        /// ECDHE with AEAD only), filtered by what the crypto provider implements.</summary>
        protected override int[] GetSupportedCipherSuites()
        {
            return TlsUtilities.GetSupportedCipherSuites(Crypto, OfferedCipherSuites);
        }
    }
}
