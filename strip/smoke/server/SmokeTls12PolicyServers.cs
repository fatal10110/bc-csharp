using System;
using System.Collections.Generic;
using System.IO;
using Org.BouncyCastle.Tls;

namespace TurboSmoke
{
    /// <summary>What a policy server did and saw, in order. Written on the server thread: read it after
    /// <see cref="SmokeServerHost.Join"/>.</summary>
    public sealed class SmokeServerLog
    {
        private readonly List<string> _events = new List<string>();

        internal void Add(string entry) => _events.Add(entry);

        internal void AddAlert(short level, short description) =>
            Add("alert " + AlertLevel.GetText(level) + " " + AlertDescription.GetText(description));

        public override string ToString() => string.Join(", ", _events);
    }

    /// <summary>
    /// #87: servers for the TLS 1.2 policy rows, on the upstream BASE library (server side): a raw ServerHello with
    /// or without renegotiation_info, a TlsServerProtocol that sends a HelloRequest after the handshake, and a server
    /// with or without extended_master_secret.
    /// </summary>
    public static class SmokeTls12PolicyServers
    {
        /// <summary>The length of each application data message in <see cref="StartHelloRequest"/>.</summary>
        public const int MessageLength = 4;

        private const int IoTimeoutMillis = 10000;

        private static readonly Lazy<SmokeServerKey> P256 =
            new Lazy<SmokeServerKey>(() => SmokeServerKey.CreateEcdsa("secp256r1"));

        /// <summary>
        /// A raw TLS 1.2 server that answers the ClientHello with a ServerHello and a second copy of it in the same
        /// record, then logs the alert the client sends. The second copy is the tripwire: a client that accepts the
        /// first one fails on it with unexpected_message. BASE TlsServerProtocol always answers the client's SCSV
        /// (RFC 5746 3.6), so leaving renegotiation_info out needs a hand-built flight. One record, so the client
        /// never closes with unread bytes: a reset could lose its alert.
        /// </summary>
        public static SmokeServerHost StartServerHello(bool renegotiationInfo, SmokeServerLog log) =>
            SmokeServerHost.Start(stream =>
            {
                byte[] hello = ReadRecord(stream, out int type);
                if (type != ContentType.handshake || hello.Length < 4 || hello[0] != HandshakeType.client_hello)
                {
                    throw new InvalidDataException("the first record is not a ClientHello");
                }
                using var helloBody = new MemoryStream(hello, 4, hello.Length - 4);
                ClientHello clientHello = ClientHello.Parse(helloBody, null);

                byte[] serverHello = ServerHelloMessage(clientHello, renegotiationInfo);
                using var flight = new MemoryStream();
                flight.Write(serverHello, 0, serverHello.Length);
                flight.Write(serverHello, 0, serverHello.Length);
                WriteHandshakeRecord(stream, flight.ToArray());

                byte[] alert = ReadRecord(stream, out type);
                if (type != ContentType.alert || alert.Length != 2)
                {
                    throw new InvalidDataException("expected a plaintext alert, got record type " + type);
                }
                log.AddAlert(alert[0], alert[1]);
            }, IoTimeoutMillis);

        /// <summary>
        /// A TLS 1.2 server that, after the handshake, reads a message, sends a HelloRequest (RFC 5246 7.4.1.1) and
        /// then a message of its own, reads another message and answers it, then reads until the client closes. The
        /// log has each step, and every alert and handshake message received after the HelloRequest.
        /// </summary>
        public static SmokeServerHost StartHelloRequest(byte[] fromServer, SmokeServerLog log) =>
            SmokeServerHost.Start(stream =>
            {
                var protocol = new HelloRequestProtocol(stream, log);
                try
                {
                    protocol.Accept(new HelloRequestServer(P256.Value, log));
                    ReadMessage(protocol, log);
                    protocol.SendHelloRequest();
                    protocol.Stream.Write(fromServer, 0, fromServer.Length);
                    ReadMessage(protocol, log);
                    protocol.Stream.Write(fromServer, 0, fromServer.Length);
                    if (protocol.Stream.Read(new byte[1], 0, 1) > 0)
                    {
                        throw new InvalidDataException("unexpected application data");
                    }
                }
                finally
                {
                    protocol.Close();
                }
            }, IoTimeoutMillis);

        /// <summary>
        /// A TLS 1.2 echo server that answers the client's extended_master_secret, or ignores it like a server that
        /// predates RFC 7627. The log has whether the client offered it and whether the finished handshake used it.
        /// </summary>
        public static SmokeServerHost StartExtendedMasterSecret(bool supported, SmokeServerLog log) =>
            SmokeServerHost.StartTls(new ExtendedMasterSecretServer(P256.Value, supported, log), null, IoTimeoutMillis);

        private static void ReadMessage(TlsServerProtocol protocol, SmokeServerLog log)
        {
            ReadExactly(protocol.Stream, MessageLength);
            log.Add("data");
        }

        /// <summary>A ServerHello handshake message (RFC 5246 7.4.1.3): extended_master_secret when the client
        /// offered it, so renegotiation_info is all that can be missing.</summary>
        private static byte[] ServerHelloMessage(ClientHello clientHello, bool renegotiationInfo)
        {
            var extensions = new Dictionary<int, byte[]>();
            if (renegotiationInfo)
            {
                extensions.Add(ExtensionType.renegotiation_info, new byte[] { 0 });
            }
            if (TlsExtensionsUtilities.HasExtendedMasterSecretExtension(clientHello.Extensions))
            {
                TlsExtensionsUtilities.AddExtendedMasterSecretExtension(extensions);
            }
            var random = new byte[32]; // no RFC 8446 4.1.3 downgrade sentinel
            using var body = new MemoryStream();
            new ServerHello(ProtocolVersion.TLSv12, random, TlsUtilities.EmptyBytes,
                CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, extensions).Encode(null, body);

            using var message = new MemoryStream();
            TlsUtilities.WriteUint8(HandshakeType.server_hello, message);
            TlsUtilities.WriteUint24((int)body.Length, message);
            body.WriteTo(message);
            return message.ToArray();
        }

        private static void WriteHandshakeRecord(Stream stream, byte[] fragment)
        {
            using var record = new MemoryStream();
            TlsUtilities.WriteUint8(ContentType.handshake, record);
            TlsUtilities.WriteVersion(ProtocolVersion.TLSv12, record);
            TlsUtilities.WriteUint16(fragment.Length, record);
            record.Write(fragment, 0, fragment.Length);
            record.WriteTo(stream);
            stream.Flush();
        }

        /// <summary>One TLSPlaintext record's fragment (RFC 5246 6.2.1).</summary>
        private static byte[] ReadRecord(Stream stream, out int contentType)
        {
            byte[] header = ReadExactly(stream, 5);
            contentType = header[0];
            return ReadExactly(stream, (header[3] << 8) | header[4]);
        }

        private static byte[] ReadExactly(Stream stream, int length)
        {
            var buffer = new byte[length];
            int read = 0;
            while (read < length)
            {
                int n = stream.Read(buffer, read, length - read);
                if (n <= 0)
                {
                    throw new EndOfStreamException("client closed after " + read + " of " + length + " bytes");
                }
                read += n;
            }
            return buffer;
        }

        private sealed class HelloRequestServer : SmokeTlsServer
        {
            private readonly SmokeServerLog _log;

            internal HelloRequestServer(SmokeServerKey key, SmokeServerLog log)
                : base(key)
            {
                _log = log;
                Versions = Tls12Only;
            }

            public override void NotifyAlertReceived(short alertLevel, short alertDescription) =>
                _log.AddAlert(alertLevel, alertDescription);
        }

        private sealed class ExtendedMasterSecretServer : SmokeTlsServer
        {
            private readonly bool _supported;
            private readonly SmokeServerLog _log;

            internal ExtendedMasterSecretServer(SmokeServerKey key, bool supported, SmokeServerLog log)
                : base(key)
            {
                _supported = supported;
                _log = log;
                Versions = Tls12Only;
            }

            public override bool ShouldUseExtendedMasterSecret() => _supported;

            public override void ProcessClientExtensions(IDictionary<int, byte[]> clientExtensions)
            {
                base.ProcessClientExtensions(clientExtensions);
                _log.Add("extended_master_secret "
                    + (TlsExtensionsUtilities.HasExtendedMasterSecretExtension(clientExtensions) ? "" : "not ")
                    + "offered");
            }

            public override void NotifyHandshakeComplete()
            {
                base.NotifyHandshakeComplete();
                _log.Add(m_context.SecurityParameters.IsExtendedMasterSecret ? "negotiated" : "not negotiated");
            }
        }

        private sealed class HelloRequestProtocol : TlsServerProtocol
        {
            private readonly SmokeServerLog _log;
            private bool _requested;

            internal HelloRequestProtocol(Stream stream, SmokeServerLog log)
                : base(stream)
            {
                _log = log;
            }

            internal void SendHelloRequest()
            {
                _requested = true;
                SendHelloRequestMessage();
                _log.Add("hello_request sent");
            }

            /// <summary>BASE makes a received no_renegotiation fatal; this server goes on (RFC 5246 7.2.2 leaves that
            /// to the requester), so the row can see that the client's side is still usable.</summary>
            protected override void HandleAlertWarningMessage(short alertDescription)
            {
                if (alertDescription != AlertDescription.no_renegotiation)
                {
                    base.HandleAlertWarningMessage(alertDescription);
                }
            }

            protected override void HandleHandshakeMessage(short type, HandshakeMessageInput buf)
            {
                if (_requested)
                {
                    _log.Add("handshake " + HandshakeType.GetText(type));
                }
                base.HandleHandshakeMessage(type, buf);
            }
        }
    }
}
