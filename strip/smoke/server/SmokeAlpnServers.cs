using Org.BouncyCastle.Tls;

namespace TurboSmoke
{
    /// <summary>
    /// #81: a hostile <see cref="SmokeTlsServer"/> that answers any ALPN offer with one fixed protocol name, offered or
    /// not. The upstream server would send no_application_protocol instead (RFC 7301 section 3.2).
    /// </summary>
    public sealed class SmokeFixedAlpnServer : SmokeTlsServer
    {
        private readonly ProtocolName m_selected;

        public SmokeFixedAlpnServer(SmokeServerKey key, string selected)
            : base(key)
        {
            m_selected = ProtocolName.AsUtf8Encoding(selected);
        }

        /// <summary>Called only when the client offered ALPN.</summary>
        protected override ProtocolName SelectProtocolName() => m_selected;
    }
}
