# frozen_string_literal: true

require_relative "../../spec_helper"

module OmniauthAuthifyTest
  # Per-example storage for values that must be shared between the WebMock
  # response block (lazily evaluated) and the driving example.
  class FlowState
    class << self
      attr_accessor :nonce
    end
  end
end

RSpec.describe OmniAuth::Strategies::Authify do
  subject(:app) { make_application(options) }

  let(:options) { {} }
  let(:client_id) { OmniauthAuthifyTest::CLIENT_ID }
  let(:issuer) { OmniauthAuthifyTest::ISSUER }
  let(:code) { "authorization-code-xyz" }
  let(:access_token_value) { SecureRandom.hex(16) }
  let(:expires_in) { 3600 }
  let(:token_response) do
    {
      access_token: access_token_value,
      token_type: "Bearer",
      expires_in: expires_in,
      refresh_token: "refresh-token-abc",
      scope: "openid profile email",
      id_token: id_token
    }
  end
  let(:id_token) do
    make_id_token(
      claims: {
        name: "Jane User",
        given_name: "Jane",
        family_name: "User",
        preferred_username: "jane@example.com",
        email: "jane@example.com",
        email_verified: true,
        picture: "https://authify.example.com/avatar.png",
        locale: "en_US",
        zoneinfo: "America/Chicago",
        website: "https://example.com/jane",
        phone_number: "+15551234567"
      },
      nonce: issued_nonce
    )
  end
  let(:userinfo) { OmniauthAuthifyTest::USERINFO }
  let(:pkce_capture) { { verifier: nil, code: nil } }

  def issued_nonce
    OmniauthAuthifyTest::FlowState.nonce
  end

  def issued_nonce=(value)
    OmniauthAuthifyTest::FlowState.nonce = value
  end

  before do
    OmniauthAuthifyTest::FlowState.nonce = nil
    stub_request(:post, OmniauthAuthifyTest::TOKEN_URL).to_return do |request|
      params = Rack::Utils.parse_query(request.body)
      pkce_capture[:verifier] = params["code_verifier"]
      pkce_capture[:code] = params["code"]
      { body: JSON.generate(token_response),
        headers: { "Content-Type" => "application/json" } }
    end
    stub_request(:get, OmniauthAuthifyTest::USERINFO_URL).to_return(
      body: JSON.generate(userinfo),
      headers: { "Content-Type" => "application/json" }
    )
    stub_request(:get, OmniauthAuthifyTest::JWKS_URI).to_return(body: jwks_response)
  end

  def start_request_phase(params = {})
    get "/auth/authify", params

    self.issued_nonce = last_request.session["omniauth.authify.authorize_params"][:nonce]
  end

  def complete_callback
    redirect_uri = query_of(last_response.headers["Location"])["redirect_uri"]
    callback_params = { code: code, state: last_request.session["omniauth.state"] }

    get redirect_uri, callback_params
  end

  def flow_through_callback(params = {})
    start_request_phase(params)
    complete_callback

    expect(last_response.status).to eq(200)
    MultiJson.decode(last_response.body)
  end

  def expect_invalid_credentials_failure
    complete_callback

    expect(last_response.status).to eq(302)
    expect(last_response.headers["Location"]).to match(%r{/auth/failure\?.*invalid_credentials})
  end

  describe "successful callback" do
    let(:auth) { flow_through_callback }

    it "exposes the provider and uid" do
      expect(auth["provider"]).to eq("authify")
      expect(auth["uid"]).to eq("424242")
    end

    it "builds info from ID token claims" do
      expect(auth["info"]["email"]).to eq("jane@example.com")
      expect(auth["info"]["first_name"]).to eq("Jane")
      expect(auth["info"]["last_name"]).to eq("User")
    end

    it "includes credentials" do
      expect(auth["credentials"]["token"]).to eq(access_token_value)
      expect(auth["credentials"]["expires"]).to be true
      expect(auth["credentials"]["expires_at"]).not_to be_nil
      expect(auth["credentials"]["refresh_token"]).to eq("refresh-token-abc")
      expect(auth["credentials"]["id_token"]).to be_a(String)
    end

    it "includes verified ID token claims in extra" do
      expect(auth["extra"]["id_info"]["iss"]).to eq(issuer)
      expect(auth["extra"]["raw_info"]).not_to be_nil
    end

    it "sends the PKCE code_verifier with the authorization code" do
      flow_through_callback

      expect(pkce_capture[:code]).to eq(code)
      expect(pkce_capture[:verifier]).to match(/\A[\w-]{43,128}\z/)
    end
  end

  describe "callback error handling" do
    let(:id_token) { make_id_token(nonce: "mismatched-nonce") }

    before do
      get "/auth/authify"
      redirect_uri = query_of(last_response.headers["Location"])["redirect_uri"]
      callback_params = { code: code, state: last_request.session["omniauth.state"] }

      get redirect_uri, callback_params
    end

    it "fails with invalid_credentials when the nonce does not match" do
      expect(last_response.status).to eq(302)
      expect(last_response.headers["Location"]).to match(%r{/auth/failure\?.*invalid_credentials})
    end
  end

  describe "callback with provider error" do
    it "redirects to failure with the provider's error" do
      get "/auth/authify"
      state_value = last_request.session["omniauth.state"]

      get "/auth/authify/callback", error: "access_denied", state: state_value

      expect(last_response.status).to eq(302)
      expect(last_response.headers["Location"]).to match(%r{/auth/failure\?.*access_denied})
    end
  end

  describe "callback with stale or missing session state" do
    it "fails with csrf_detected when state is absent from the session" do
      # Simulates a replayed or garbage callback: state param present, but no
      # state in the session. The parent class would raise NoMethodError here.
      get "/auth/authify"
      # Delete the stored state without completing the flow, then call back
      get "/auth/authify/callback", code: "some-code", state: "attacker-chosen-state"

      expect(last_response.status).to eq(302)
      expect(last_response.headers["Location"]).to match(%r{/auth/failure\?.*csrf_detected})
    end

    it "fails cleanly with csrf_detected when the state param is empty" do
      get "/auth/authify"

      get "/auth/authify/callback", code: "some-code", state: ""

      location = last_response.headers["Location"]
      expect(last_response.status).to eq(302)
      expect(location).to match(%r{/auth/failure\?.*(csrf_detected|access_denied)})
    end

    it "fails with csrf_detected when the param does not match the session" do
      get "/auth/authify"
      state_value = last_request.session["omniauth.state"]

      get "/auth/authify/callback", code: "some-code", state: "#{state_value}aa"

      expect(last_response.status).to eq(302)
      expect(last_response.headers["Location"]).to match(%r{/auth/failure\?.*csrf_detected})
    end
  end

  describe "userinfo claims with ID token verification enabled" do
    let(:id_token) do
      make_id_token(
        claims: {
          name: "ID Token Name",
          preferred_username: "jane",
          email: "jane@example.com",
          email_verified: true,
          custom_claim: "from-id-token"
        },
        nonce: issued_nonce
      )
    end
    let(:userinfo) do
      {
        "sub" => "424242",
        "name" => "Userinfo Name",
        "given_name" => "Jane",
        "family_name" => "User",
        "preferred_username" => "userinfo-jane",
        "email" => "other@example.com",
        "picture" => "https://authify.example.com/avatar.png",
        "locale" => "en_US",
        "zoneinfo" => "America/Chicago",
        "website" => "https://example.com/jane",
        "phone_number" => "+15551234567",
        "groups" => ["admins"]
      }
    end

    it "merges userinfo fields and keeps verified ID token claims authoritative" do
      auth = flow_through_callback
      expect(auth["uid"]).to eq("424242")
      expect(auth["info"]).to include(
        "name" => "ID Token Name",
        "email" => "jane@example.com",
        "email_verified" => true,
        "nickname" => "jane",
        "first_name" => "Jane",
        "last_name" => "User",
        "image" => "https://authify.example.com/avatar.png",
        "location" => "America/Chicago",
        "phone" => "+15551234567",
        "groups" => ["admins"],
        "urls" => { "website" => "https://example.com/jane" }
      )
      expect(auth["extra"]["raw_info"]).to include(
        "sub" => "424242",
        "name" => "ID Token Name",
        "given_name" => "Jane",
        "groups" => ["admins"],
        "custom_claim" => "from-id-token"
      )
    end

    it "keeps id_info limited to ID token claims" do
      id_info = flow_through_callback.dig("extra", "id_info")

      expect(id_info).to include("name" => "ID Token Name", "custom_claim" => "from-id-token")
      expect(id_info).not_to include("given_name", "groups", "zoneinfo")
    end

    it "sends the bearer token and JSON accept header to userinfo" do
      flow_through_callback

      expect(a_request(:get, OmniauthAuthifyTest::USERINFO_URL).with(
               headers: { "Authorization" => "Bearer #{access_token_value}",
                          "Accept" => "application/json" }
             )).to have_been_made.once
    end
  end

  describe "userinfo failures with ID token verification enabled" do
    let(:id_token) do
      make_id_token(
        claims: { name: "ID Token Name", email: "jane@example.com" },
        nonce: issued_nonce
      )
    end

    shared_examples_for "falls back to verified ID token claims" do
      it "authenticates with ID token claims only" do
        auth = flow_through_callback

        expect(auth["uid"]).to eq("424242")
        expect(auth["info"]).to include("name" => "ID Token Name",
                                        "email" => "jane@example.com")
        expect(auth["info"]["first_name"]).to be_nil
        expect(auth["extra"]["raw_info"]).not_to include("given_name")
        expect(auth["extra"]["id_info"]["iss"]).to eq(issuer)
      end
    end

    context "when userinfo raises a network error" do
      before { stub_request(:get, OmniauthAuthifyTest::USERINFO_URL).to_raise(SocketError) }

      it_behaves_like "falls back to verified ID token claims"
    end

    context "when userinfo raises a TLS error" do
      before { stub_request(:get, OmniauthAuthifyTest::USERINFO_URL).to_raise(Faraday::SSLError) }

      it_behaves_like "falls back to verified ID token claims"
    end

    context "when userinfo returns an HTTP error" do
      before do
        stub_request(:get, OmniauthAuthifyTest::USERINFO_URL).to_return(
          status: 500, body: JSON.generate(error: "boom"),
          headers: { "Content-Type" => "application/json" }
        )
      end

      it_behaves_like "falls back to verified ID token claims"
    end

    context "when userinfo returns malformed JSON" do
      before do
        stub_request(:get, OmniauthAuthifyTest::USERINFO_URL).to_return(
          status: 200, body: "{not-json",
          headers: { "Content-Type" => "application/json" }
        )
      end

      it_behaves_like "falls back to verified ID token claims"
    end

    context "when userinfo returns a non-object JSON value" do
      before do
        stub_request(:get, OmniauthAuthifyTest::USERINFO_URL).to_return(
          status: 200, body: JSON.generate(%w[not an object]),
          headers: { "Content-Type" => "application/json" }
        )
      end

      it_behaves_like "falls back to verified ID token claims"
    end

    context "when userinfo is missing sub" do
      before do
        stub_request(:get, OmniauthAuthifyTest::USERINFO_URL).to_return(
          status: 200, body: JSON.generate(userinfo.except("sub")),
          headers: { "Content-Type" => "application/json" }
        )
      end

      it_behaves_like "falls back to verified ID token claims"
    end

    context "when userinfo sub does not match the ID token" do
      before do
        stub_request(:get, OmniauthAuthifyTest::USERINFO_URL).to_return(
          status: 200, body: JSON.generate(userinfo.merge("sub" => "999999")),
          headers: { "Content-Type" => "application/json" }
        )
      end

      it_behaves_like "falls back to verified ID token claims"
    end
  end

  describe "when ID token verification is disabled and no id token is issued" do
    let(:options) { { verify_id_token: false, pkce: false } }
    let(:token_response) do
      {
        access_token: access_token_value,
        token_type: "Bearer",
        expires_in: expires_in,
        scope: "openid profile email"
      }
    end

    it "falls back to userinfo claims" do
      auth = flow_through_callback

      expect(auth["uid"]).to eq("424242")
      expect(auth["info"]["email"]).to eq("jane@example.com")
      expect(auth["extra"]["raw_info"]["zoneinfo"]).to eq("America/Chicago")
    end

    context "when userinfo returns malformed JSON" do
      before do
        stub_request(:get, OmniauthAuthifyTest::USERINFO_URL).to_return(
          status: 200, body: "{not-json",
          headers: { "Content-Type" => "application/json" }
        )
        start_request_phase
      end

      it "fails with invalid_credentials" do
        expect_invalid_credentials_failure
      end
    end

    context "when userinfo returns a non-object JSON value" do
      before do
        stub_request(:get, OmniauthAuthifyTest::USERINFO_URL).to_return(
          status: 200, body: JSON.generate(%w[not an object]),
          headers: { "Content-Type" => "application/json" }
        )
        start_request_phase
      end

      it "fails with invalid_credentials" do
        expect_invalid_credentials_failure
      end
    end

    context "when userinfo is missing sub" do
      before do
        stub_request(:get, OmniauthAuthifyTest::USERINFO_URL).to_return(
          status: 200, body: JSON.generate(userinfo.except("sub")),
          headers: { "Content-Type" => "application/json" }
        )
        start_request_phase
      end

      it "fails with invalid_credentials" do
        expect_invalid_credentials_failure
      end
    end

    context "when userinfo sub is not a non-empty string" do
      before do
        stub_request(:get, OmniauthAuthifyTest::USERINFO_URL).to_return(
          status: 200, body: JSON.generate(userinfo.merge("sub" => "")),
          headers: { "Content-Type" => "application/json" }
        )
        start_request_phase
      end

      it "fails with invalid_credentials" do
        expect_invalid_credentials_failure
      end
    end

    context "when userinfo returns an HTTP error" do
      before do
        stub_request(:get, OmniauthAuthifyTest::USERINFO_URL).to_return(
          status: 401, body: JSON.generate(error: "invalid_token"),
          headers: { "Content-Type" => "application/json" }
        )
        start_request_phase
      end

      it "fails with invalid_credentials" do
        expect_invalid_credentials_failure
      end
    end

    context "when userinfo raises a TLS error" do
      before do
        stub_request(:get, OmniauthAuthifyTest::USERINFO_URL).to_raise(Faraday::SSLError)
        start_request_phase
      end

      it "fails with invalid_credentials" do
        expect_invalid_credentials_failure
      end
    end

    context "when userinfo connection fails through Faraday" do
      before do
        stub_request(:get, OmniauthAuthifyTest::USERINFO_URL).to_raise(SocketError)
        start_request_phase
      end

      it "fails with timeout for the wrapped connection error" do
        complete_callback

        expect(last_response.status).to eq(302)
        expect(last_response.headers["Location"]).to match(%r{/auth/failure\?.*timeout})
      end
    end

    context "when userinfo times out directly" do
      before do
        stub_request(:get, OmniauthAuthifyTest::USERINFO_URL)
          .to_raise(OAuth2::TimeoutError.new("execution expired"))
        start_request_phase
      end

      it "fails with timeout" do
        complete_callback

        expect(last_response.status).to eq(302)
        expect(last_response.headers["Location"]).to match(%r{/auth/failure\?.*timeout})
      end
    end

    context "when userinfo raises SocketError directly" do
      before do
        # Stub the userinfo GET so the raw SocketError reaches callback_phase;
        # the WebMock path wraps it in Faraday::ConnectionFailed ->
        # OAuth2::ConnectionError -> timeout before it gets here.
        # rubocop:disable-next RSpec/AnyInstance -- exercise raw SocketError rescue branch
        allow_any_instance_of(OAuth2::AccessToken).to receive(:get).and_raise(SocketError)
        start_request_phase
      end

      it "fails with failed_to_connect" do
        complete_callback

        expect(last_response.status).to eq(302)
        expect(last_response.headers["Location"])
          .to match(%r{/auth/failure\?.*failed_to_connect})
      end
    end
  end

  describe "when ID token verification is enabled and the ID token is missing" do
    let(:token_response) do
      {
        access_token: access_token_value,
        token_type: "Bearer",
        expires_in: expires_in,
        scope: "openid profile email"
      }
    end

    it "fails with invalid_credentials" do
      start_request_phase

      expect_invalid_credentials_failure
    end
  end

  describe "max_age auth_time validation at callback" do
    let(:id_token) { make_id_token(nonce: issued_nonce) }

    it "accepts a fresh auth_time when max_age is requested" do
      auth = flow_through_callback(max_age: "300")

      expect(auth["uid"]).to eq("424242")
    end

    context "when auth_time is older than max_age" do
      let(:id_token) do
        make_id_token(claims: { auth_time: Time.now.to_i - 4000 }, nonce: issued_nonce)
      end

      it "fails with invalid_credentials" do
        start_request_phase(max_age: "300")

        expect_invalid_credentials_failure
      end
    end
  end
end
