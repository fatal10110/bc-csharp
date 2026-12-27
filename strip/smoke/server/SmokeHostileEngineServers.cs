using System;
using System.Collections.Generic;
using System.IO;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

namespace TurboSmoke
{
    /// <summary>
    /// #86: BASE servers whose records are rearranged on their way out. The handshake, its transcript and its keys are
    /// BASE's own; an <see cref="EngineScript"/> sees every plaintext record (<see cref="EngineWire"/>) and the
    /// plaintext of every encrypted record (<see cref="EngineCipher"/>) and decides what goes on the wire: several
    /// messages in one record, a message split across a key change, or extra records BASE has no API for (empty
    /// application data, unknown alerts, floods of ChangeCipherSpec).
    /// </summary>
    public static class SmokeHostileEngineServers
    {
        /// <summary>A NewSessionTicket the client parses and ignores (RFC 8446 4.6.1): lifetime 3600, age_add 0, a
        /// 1-byte nonce, a 1-byte ticket, no extensions.</summary>
        public static readonly byte[] NewSessionTicket =
        {
            (byte)HandshakeType.new_session_ticket, 0, 0, 15, 0, 0, 0x0E, 0x10, 0, 0, 0, 0, 1, 0, 0, 1, 0xAA, 0, 0
        };

        /// <summary>Handshakes with every record going through <paramref name="script"/>, runs
        /// <paramref name="afterHandshake"/>, then echoes until the client closes.</summary>
        public static SmokeServerHost Start(EngineServer server, EngineScript script,
            Action<EngineServerProtocol> afterHandshake = null) =>
            SmokeServerHost.Start(stream =>
            {
                var wire = new EngineWire(stream, script);
                server.Wire = wire;
                var protocol = new EngineServerProtocol(wire);
                try
                {
                    protocol.Accept(server);
                    afterHandshake?.Invoke(protocol);
                    SmokeServerHost.EchoUntilClosed(protocol);
                }
                finally
                {
                    protocol.Close();
                }
            });

        /// <summary>A certificate for <paramref name="key"/>'s public key whose KeyUsage extension value is
        /// <paramref name="keyUsageDer"/>, whatever those bytes are. Garbage signature: nothing on the client verifies
        /// certificate signatures (decision A).</summary>
        public static byte[] CertificateWithKeyUsage(SmokeServerKey key, byte[] keyUsageDer)
        {
            X509CertificateStructure source = X509CertificateStructure.GetInstance(key.CertificateDer);
            var extensions = new X509ExtensionsGenerator();
            extensions.AddExtension(X509Extensions.KeyUsage, true, keyUsageDer);
            var tbs = new V3TbsCertificateGenerator();
            tbs.SetSerialNumber(new DerInteger(BigInteger.ValueOf(86)));
            tbs.SetSignature(source.SignatureAlgorithm);
            tbs.SetIssuer(source.Subject);
            tbs.SetSubject(source.Subject);
            tbs.SetStartDate(new Time(DateTime.UtcNow.AddHours(-1)));
            tbs.SetEndDate(new Time(DateTime.UtcNow.AddDays(1)));
            tbs.SetSubjectPublicKeyInfo(source.SubjectPublicKeyInfo);
            tbs.SetExtensions(extensions.Generate());
            return new X509CertificateStructure(tbs.GenerateTbsCertificate(), source.SignatureAlgorithm,
                new DerBitString(new byte[64])).GetEncoded(Asn1Encodable.Der);
        }

        internal static byte[] Concat(params byte[][] parts)
        {
            using (var buffer = new MemoryStream())
            {
                foreach (byte[] part in parts)
                {
                    buffer.Write(part, 0, part.Length);
                }
                return buffer.ToArray();
            }
        }

        internal static byte[] Slice(byte[] data, int from, int to) => data.AsSpan(from, to - from).ToArray();
    }

    /// <summary>A <see cref="SmokeTlsServer"/> for one protocol version whose ciphers are <see cref="EngineCipher"/>s.
    /// </summary>
    public sealed class EngineServer : SmokeTlsServer
    {
        private readonly EngineCrypto _crypto = new EngineCrypto();

        public EngineServer(SmokeServerKey key, bool tls13)
            : base(key)
        {
            Versions = tls13 ? Tls13Only : Tls12Only;
        }

        /// <summary>The only group the server supports, or null for the default list. One the client sends no key
        /// share for makes a TLS 1.3 server answer with a HelloRetryRequest (RFC 8446 4.1.4).</summary>
        public int? OnlyGroup { get; set; }

        public override TlsCrypto Crypto => _crypto;

        internal EngineWire Wire
        {
            set => _crypto.Wire = value;
        }

        public override int[] GetSupportedGroups() =>
            OnlyGroup.HasValue ? new[] { OnlyGroup.Value } : base.GetSupportedGroups();

        private sealed class EngineCrypto : BcTlsCrypto
        {
            internal EngineCrypto()
                : base(new SecureRandom())
            {
            }

            internal EngineWire Wire { get; set; }

            public override TlsCipher CreateCipher(TlsCryptoParameters cryptoParams, int encryptionAlgorithm,
                int macAlgorithm)
            {
                var cipher = new EngineCipher(base.CreateCipher(cryptoParams, encryptionAlgorithm, macAlgorithm), Wire);
                Wire.Cipher = cipher;
                return cipher;
            }
        }
    }

    /// <summary>TlsServerProtocol with its protected KeyUpdate exposed.</summary>
    public sealed class EngineServerProtocol : TlsServerProtocol
    {
        internal EngineServerProtocol(EngineWire wire)
            : base(wire)
        {
            Wire = wire;
        }

        public EngineWire Wire { get; }

        /// <summary>Sends KeyUpdate(update_not_requested) and moves the sending keys on (RFC 8446 4.6.3).</summary>
        public void SendKeyUpdate() => Send13KeyUpdate(false);

        /// <summary>Sends the handshake <paramref name="message"/> cut in two after <paramref name="split"/> bytes,
        /// with a record of another type between the two records (RFC 8446 5.1 forbids it).</summary>
        public void SendInterrupted(byte[] message, int split, short contentType, byte[] content)
        {
            Wire.Cipher.Emit(ContentType.handshake, SmokeHostileEngineServers.Slice(message, 0, split));
            Wire.Cipher.Emit(contentType, content);
            Wire.Cipher.Emit(ContentType.handshake, SmokeHostileEngineServers.Slice(message, split, message.Length));
        }
    }

    /// <summary>The server's transport. The record layer writes one record per Write call; plaintext records go to
    /// <see cref="EngineScript.OnPlainRecord"/>, encrypted ones have already been written by <see cref="EngineCipher"/>
    /// and only leave a placeholder here, which is discarded.</summary>
    public sealed class EngineWire : Stream
    {
        private readonly Stream _inner;

        internal EngineWire(Stream inner, EngineScript script)
        {
            _inner = inner;
            Script = script;
        }

        internal EngineScript Script { get; }

        internal bool DiscardNextWrite { get; set; }

        /// <summary>The cipher BASE created last: after the handshake, the application traffic one.</summary>
        public EngineCipher Cipher { get; internal set; }

        public void WriteRaw(byte[] data) => _inner.Write(data, 0, data.Length);

        /// <summary>A plaintext record, version TLS 1.2 (RFC 8446 5.1).</summary>
        public void WritePlain(short contentType, byte[] fragment) => WriteRaw(SmokeHostileEngineServers.Concat(
            new[] { (byte)contentType, (byte)3, (byte)3, (byte)(fragment.Length >> 8), (byte)fragment.Length },
            fragment));

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() => _inner.Flush();

        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count)
        {
            if (DiscardNextWrite)
            {
                DiscardNextWrite = false;
                return;
            }
            // The record header is 5 bytes: type, version, length (RFC 8446 5.1).
            Script.OnPlainRecord(this, buffer[offset],
                SmokeHostileEngineServers.Slice(buffer, offset + 5, offset + count));
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
            }
            base.Dispose(disposing);
        }
    }

    /// <summary>BASE's cipher with the script in front of the encoder. It counts its own sequence numbers, because a
    /// script may send more or fewer records than the record layer asked for.</summary>
    public sealed class EngineCipher : TlsCipher
    {
        private const int HeaderLength = 5;

        private readonly TlsCipher _inner;
        private readonly EngineWire _wire;
        private long _sequence;

        internal EngineCipher(TlsCipher inner, EngineWire wire)
        {
            _inner = inner;
            _wire = wire;
        }

        /// <summary>Encrypts one record under the current sending key and writes it.</summary>
        public void Emit(short contentType, byte[] plaintext)
        {
            TlsEncodeResult encoded = _inner.EncodePlaintext(_sequence++, contentType, ProtocolVersion.TLSv12,
                HeaderLength, plaintext, 0, plaintext.Length);
            _wire.WritePlain(encoded.recordType, SmokeHostileEngineServers.Slice(encoded.buf,
                encoded.off + HeaderLength, encoded.off + encoded.len));
        }

        public TlsEncodeResult EncodePlaintext(long seqNo, short contentType, ProtocolVersion recordVersion,
            int headerAllocation, byte[] plaintext, int offset, int len) =>
            EncodePlaintext(seqNo, contentType, recordVersion, headerAllocation, plaintext.AsSpan(offset, len));

        public TlsEncodeResult EncodePlaintext(long seqNo, short contentType, ProtocolVersion recordVersion,
            int headerAllocation, ReadOnlySpan<byte> plaintext)
        {
            _wire.Script.OnEncrypt(_wire, this, contentType, plaintext.ToArray());
            _wire.DiscardNextWrite = true;
            return new TlsEncodeResult(new byte[headerAllocation], 0, headerAllocation, contentType);
        }

        public TlsDecodeResult DecodeCiphertext(long seqNo, short recordType, ProtocolVersion recordVersion,
            byte[] ciphertext, int offset, int len) =>
            _inner.DecodeCiphertext(seqNo, recordType, recordVersion, ciphertext, offset, len);

        public int GetCiphertextDecodeLimit(int plaintextLimit) => _inner.GetCiphertextDecodeLimit(plaintextLimit);

        public int GetCiphertextEncodeLimit(int plaintextLength, int plaintextLimit) =>
            _inner.GetCiphertextEncodeLimit(plaintextLength, plaintextLimit);

        public int GetPlaintextLimit(int ciphertextLimit) => _inner.GetPlaintextLimit(ciphertextLimit);

        public void RekeyDecoder() => _inner.RekeyDecoder();

        public void RekeyEncoder()
        {
            _inner.RekeyEncoder();
            _sequence = 0;
        }

        public bool UsesOpaqueRecordType => _inner.UsesOpaqueRecordType;
    }

    /// <summary>What to put on the wire for each record BASE writes. This base class passes everything through.
    /// </summary>
    public class EngineScript
    {
        public virtual void OnPlainRecord(EngineWire wire, short contentType, byte[] fragment) =>
            wire.WritePlain(contentType, fragment);

        public virtual void OnEncrypt(EngineWire wire, EngineCipher cipher, short contentType, byte[] plaintext) =>
            cipher.Emit(contentType, plaintext);

        protected static bool IsHandshake(short contentType, byte[] fragment, short handshakeType) =>
            contentType == ContentType.handshake && fragment.Length > 0 && fragment[0] == handshakeType;
    }

    /// <summary>
    /// The TLS 1.3 ServerHello record also carries the first <c>count</c> bytes of EncryptedExtensions in plaintext;
    /// the rest follows encrypted. The message sequence, and so the transcript, is unchanged: only the key change falls
    /// inside (or, with the whole message, after) EncryptedExtensions instead of before it.
    /// </summary>
    public sealed class ServerHelloSpansKeyChange : EngineScript
    {
        /// <summary>RFC 8446 4.1.3: first bytes of the HelloRetryRequest random.</summary>
        private static readonly byte[] HelloRetryRequestRandom = { 0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11 };

        private readonly int _count;
        private byte[] _serverHello;
        private readonly List<byte[]> _changeCipherSpecs = new List<byte[]>();

        /// <summary>Appends EncryptedExtensions bytes to the ServerHello record.</summary>
        /// <param name="count">Plaintext bytes of EncryptedExtensions; int.MaxValue for all of them.</param>
        public ServerHelloSpansKeyChange(int count)
        {
            _count = count;
        }

        /// <summary>The server sent a HelloRetryRequest first.</summary>
        public bool Retried { get; private set; }

        public override void OnPlainRecord(EngineWire wire, short contentType, byte[] fragment)
        {
            if (IsHandshake(contentType, fragment, HandshakeType.server_hello))
            {
                // Handshake header (4), legacy_version (2), random.
                if (!fragment.AsSpan(6, HelloRetryRequestRandom.Length).SequenceEqual(HelloRetryRequestRandom))
                {
                    _serverHello = fragment;
                    return;
                }
                Retried = true;
            }
            else if (_serverHello != null)
            {
                _changeCipherSpecs.Add(fragment);
                return;
            }
            base.OnPlainRecord(wire, contentType, fragment);
        }

        public override void OnEncrypt(EngineWire wire, EngineCipher cipher, short contentType, byte[] plaintext)
        {
            if (_serverHello == null)
            {
                base.OnEncrypt(wire, cipher, contentType, plaintext);
                return;
            }
            int split = Math.Min(_count, plaintext.Length);
            wire.WritePlain(ContentType.handshake, SmokeHostileEngineServers.Concat(_serverHello,
                SmokeHostileEngineServers.Slice(plaintext, 0, split)));
            _serverHello = null;
            foreach (byte[] changeCipherSpec in _changeCipherSpecs)
            {
                wire.WritePlain(ContentType.change_cipher_spec, changeCipherSpec);
            }
            if (split < plaintext.Length)
            {
                cipher.Emit(contentType, SmokeHostileEngineServers.Slice(plaintext, split, plaintext.Length));
            }
        }
    }

    /// <summary>
    /// The record of one encrypted message (Finished or KeyUpdate) also carries the first <c>count</c> bytes of a
    /// NewSessionTicket; the rest leaves in front of the server's next record, under the next key.
    /// </summary>
    public sealed class MessageSpansKeyChange : EngineScript
    {
        private readonly short _handshakeType;
        private readonly int _count;
        private byte[] _rest;

        public MessageSpansKeyChange(short handshakeType, int count)
        {
            _handshakeType = handshakeType;
            _count = count;
        }

        public override void OnEncrypt(EngineWire wire, EngineCipher cipher, short contentType, byte[] plaintext)
        {
            if (_rest != null)
            {
                cipher.Emit(ContentType.handshake, _rest);
                _rest = null;
            }
            if (IsHandshake(contentType, plaintext, _handshakeType))
            {
                byte[] ticket = SmokeHostileEngineServers.NewSessionTicket;
                int split = Math.Min(_count, ticket.Length);
                plaintext = SmokeHostileEngineServers.Concat(plaintext,
                    SmokeHostileEngineServers.Slice(ticket, 0, split));
                if (split < ticket.Length)
                {
                    _rest = SmokeHostileEngineServers.Slice(ticket, split, ticket.Length);
                }
            }
            base.OnEncrypt(wire, cipher, contentType, plaintext);
        }
    }

    /// <summary>
    /// Legitimate coalescing (RFC 8446 5.1, RFC 5246 6.2.1): the messages of a flight that share one key travel in
    /// <c>records</c> records of about equal size, cut without regard to message boundaries. TLS 1.3:
    /// EncryptedExtensions to Finished. TLS 1.2: ServerHello to ServerHelloDone. A KeyUpdate gets two
    /// NewSessionTickets in front of it, in its own record.
    /// </summary>
    public sealed class CoalescedFlights : EngineScript
    {
        private readonly int _records;
        private readonly List<byte[]> _flight = new List<byte[]>();

        public CoalescedFlights(int records)
        {
            _records = records;
        }

        /// <summary>Messages the largest flight had: the row checks that something was coalesced.</summary>
        public int Coalesced { get; private set; }

        public override void OnPlainRecord(EngineWire wire, short contentType, byte[] fragment)
        {
            // A TLS 1.3 ServerHello ends at its key change: only TLS 1.2 flights are plaintext.
            if (contentType != ContentType.handshake || Tls13)
            {
                base.OnPlainRecord(wire, contentType, fragment);
                return;
            }
            _flight.Add(fragment);
            if (fragment[0] == HandshakeType.server_hello_done)
            {
                Send(part => wire.WritePlain(ContentType.handshake, part), () => Between?.Invoke(wire, null));
            }
        }

        /// <summary>Set for a TLS 1.3 server.</summary>
        public bool Tls13 { get; set; }

        /// <summary>Writes something between two records of a flight; the cipher is null in a plaintext (TLS 1.2)
        /// flight. With 3 records the first cut is inside the Certificate message, by far the longest one.</summary>
        public Action<EngineWire, EngineCipher> Between { get; set; }

        public override void OnEncrypt(EngineWire wire, EngineCipher cipher, short contentType, byte[] plaintext)
        {
            if (contentType != ContentType.handshake || !Tls13)
            {
                base.OnEncrypt(wire, cipher, contentType, plaintext);
                return;
            }
            if (plaintext[0] == HandshakeType.key_update)
            {
                _flight.Add(SmokeHostileEngineServers.NewSessionTicket);
                _flight.Add(SmokeHostileEngineServers.NewSessionTicket);
            }
            _flight.Add(plaintext);
            if (plaintext[0] == HandshakeType.key_update || plaintext[0] == HandshakeType.finished)
            {
                Send(part => cipher.Emit(ContentType.handshake, part), () => Between?.Invoke(wire, cipher));
            }
        }

        private void Send(Action<byte[]> write, Action between)
        {
            byte[] all = SmokeHostileEngineServers.Concat(_flight.ToArray());
            Coalesced = Math.Max(Coalesced, _flight.Count);
            _flight.Clear();
            for (int i = 0; i < _records; i++)
            {
                if (i > 0)
                {
                    between();
                }
                write(SmokeHostileEngineServers.Slice(all, all.Length * i / _records,
                    all.Length * (i + 1) / _records));
            }
        }
    }

    /// <summary>TLS 1.3: <c>count</c> ChangeCipherSpec records (RFC 8446 D.4) in front of the first encrypted record.
    /// </summary>
    public sealed class ChangeCipherSpecFlood : EngineScript
    {
        private int _count;

        public ChangeCipherSpecFlood(int count)
        {
            _count = count;
        }

        public override void OnEncrypt(EngineWire wire, EngineCipher cipher, short contentType, byte[] plaintext)
        {
            for (; _count > 0; _count--)
            {
                wire.WritePlain(ContentType.change_cipher_spec, new byte[] { 1 });
            }
            base.OnEncrypt(wire, cipher, contentType, plaintext);
        }
    }
}
