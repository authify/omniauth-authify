# frozen_string_literal: true

require "fileutils"
require "openssl"
require "securerandom"
require "socket"
require "tmpdir"

# Minimal TLS-terminating TCP proxy for the live smoke tests.
#
# Authify's production image marks its session cookie Secure, so plain-HTTP
# smoke runs are brittle. Instead of changing Authify's production defaults,
# the smoke harness terminates TLS locally on https://localhost:4000 and
# forwards raw traffic to Authify's plain HTTP listener (default
# 127.0.0.1:4001). The self-signed certificate is written to
# SMOKE_TLS_DIR/cert.pem and trusted by curl (CURL_CA_BUNDLE) and Ruby
# Net::HTTP/Faraday (SSL_CERT_FILE).
class SmokeTlsProxy
  def initialize
    @listen_host = ENV.fetch("SMOKE_TLS_BIND", "127.0.0.1")
    @listen_port = Integer(ENV.fetch("SMOKE_TLS_LISTEN_PORT", "4000"))
    @backend_host = ENV.fetch("SMOKE_TLS_BACKEND_HOST", "127.0.0.1")
    @backend_port = Integer(ENV.fetch("SMOKE_TLS_BACKEND_PORT", "4001"))
    @tls_dir = ENV.fetch("SMOKE_TLS_DIR", File.join(Dir.tmpdir, "omniauth-authify-smoke-tls"))
  end

  def run
    FileUtils.mkdir_p(@tls_dir)
    cert_path, key_path = ensure_certificate
    context = build_context(cert_path, key_path)
    server = TCPServer.new(@listen_host, @listen_port)
    warn "TLS proxy listening on https://#{@listen_host}:#{@listen_port} -> " \
         "http://#{@backend_host}:#{@backend_port} (cert: #{cert_path})"
    loop do
      client = server.accept
      Thread.new(client) { |socket| handle_connection(socket, context) }
    end
  end

  private

  def ensure_certificate
    cert_path = File.join(@tls_dir, "cert.pem")
    key_path = File.join(@tls_dir, "key.pem")
    return [cert_path, key_path] if File.exist?(cert_path) && File.exist?(key_path)

    key = OpenSSL::PKey::RSA.new(2048)
    cert = build_certificate(key)
    File.write(cert_path, cert.to_pem)
    File.write(key_path, key.to_pem)
    File.chmod(0o600, key_path)
    [cert_path, key_path]
  end

  def build_certificate(key)
    cert = OpenSSL::X509::Certificate.new
    configure_certificate_identity(cert)
    cert.public_key = key.public_key
    configure_certificate_validity(cert)
    add_certificate_extensions(cert)
    cert.sign(key, OpenSSL::Digest.new("SHA256"))
    cert
  end

  def configure_certificate_identity(cert)
    cert.version = 2
    cert.serial = SecureRandom.random_number(2**32)
    cert.subject = OpenSSL::X509::Name.parse("/CN=localhost")
    cert.issuer = cert.subject
  end

  def configure_certificate_validity(cert)
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 86_400
  end

  def add_certificate_extensions(cert)
    factory = OpenSSL::X509::ExtensionFactory.new
    factory.subject_certificate = cert
    factory.issuer_certificate = cert
    cert.add_extension(factory.create_extension("basicConstraints", "CA:TRUE", true))
    cert.add_extension(factory.create_extension("keyUsage",
                                                "digitalSignature,keyEncipherment,keyCertSign",
                                                true))
    cert.add_extension(factory.create_extension("extendedKeyUsage", "serverAuth", false))
    cert.add_extension(factory.create_extension("subjectAltName",
                                                "DNS:localhost,IP:127.0.0.1", false))
  end

  def build_context(cert_path, key_path)
    context = OpenSSL::SSL::SSLContext.new
    context.cert = OpenSSL::X509::Certificate.new(File.read(cert_path))
    context.key = OpenSSL::PKey.read(File.read(key_path))
    context
  end

  def handle_connection(client, context)
    ssl = OpenSSL::SSL::SSLSocket.new(client, context)
    ssl.sync_close = true
    ssl.accept
    backend = TCPSocket.new(@backend_host, @backend_port)
    pump_both_ways(ssl, backend)
  rescue OpenSSL::SSL::SSLError, SystemCallError, IOError => e
    warn "TLS proxy connection error: #{e.class}: #{e.message}"
  ensure
    ssl&.close unless ssl&.closed?
    client.close unless client.closed?
  end

  def pump_both_ways(ssl, backend)
    upstream = Thread.new { copy_and_half_close(ssl, backend) }
    downstream = Thread.new { copy_and_half_close(backend, ssl) }
    upstream.join
    downstream.join
  ensure
    backend.close unless backend.closed?
  end

  def copy_and_half_close(source, destination)
    IO.copy_stream(source, destination)
    destination.close_write
  rescue IOError, SystemCallError, OpenSSL::SSL::SSLError
    nil
  end
end

SmokeTlsProxy.new.run if $PROGRAM_NAME == __FILE__
