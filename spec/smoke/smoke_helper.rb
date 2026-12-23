# frozen_string_literal: true

# Small helpers for the bash-driven smoke tests. Usage:
#
#   ruby smoke_helper.rb consent_fields <html-file> <approve|deny> <output-file>
#   ruby smoke_helper.rb config_settings <html-file> <output-file> <csrf> key=value ...
#   ruby smoke_helper.rb parse_query "<url>"      # prints key=value per line
#
# Used by run_smoke_tests.sh and bootstrap_authify.sh, keeping the smoke
# harness in the project's language.
require "cgi"
require "uri"

def parse_html_attributes(tag)
  attrs = {}
  tag.scan(/([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*"([^"]*)")?/) do |name, value|
    attrs[name] = value.nil? || CGI.unescapeHTML(value)
  end
  attrs
end

def settings_form(html)
  forms = html.scan(%r{<form\b.*?</form>}m)
  form = forms.find { |candidate| candidate.include?('name="settings[') }
  abort "FAIL: no settings form found in configuration page" unless form
  form
end

def input_fields(form)
  fields = []
  form.scan(/<input\b[^>]*>/).each do |tag|
    attrs = parse_html_attributes(tag)
    name = attrs["name"]
    next unless name.is_a?(String) && name.start_with?("settings[")
    next if attrs["type"] == "checkbox" && !attrs["checked"]
    next if %w[submit button].include?(attrs["type"])

    fields << [name, attrs["value"].is_a?(String) ? attrs["value"] : ""]
  end
  fields
end

def settings_field_name(tag)
  name = parse_html_attributes(tag)["name"]
  name if name.is_a?(String) && name.start_with?("settings[")
end

def selected_option_value(select_tag)
  options = select_tag.scan(/<option\b[^>]*>/).map { |opt| parse_html_attributes(opt) }
  selected = options.find { |opt| opt["selected"] } || options.first
  value = selected && selected["value"]
  value.is_a?(String) ? value : ""
end

def select_fields(form)
  form.scan(%r{<select\b[^>]*>.*?</select>}m).filter_map do |tag|
    name = settings_field_name(tag[/\A<select\b[^>]*>/m])
    next unless name

    [name, selected_option_value(tag)]
  end
end

def textarea_fields(form)
  form.scan(%r{<textarea\b[^>]*>.*?</textarea>}m).filter_map do |tag|
    opening_tag = tag[/\A<textarea\b[^>]*>/m]
    attrs = parse_html_attributes(opening_tag)
    name = attrs["name"]
    next unless name.is_a?(String) && name.start_with?("settings[")

    content = tag.sub(/\A<textarea\b[^>]*>/m, "").sub(%r{</textarea>\z}, "")
    [name, CGI.unescapeHTML(content)]
  end
end

def complete_settings_fields(html, overrides)
  form = settings_form(html)
  fields = input_fields(form) + select_fields(form) + textarea_fields(form)
  by_name = fields.to_h
  overrides.each { |key, value| by_name[key] = value }
  by_name
end

case ARGV[0]
when "consent_fields"
  html = File.read(ARGV[1])
  forms = html.scan(%r{<form.*?</form>}m)
  needle = %(name="approve" value="#{ARGV[2]}")
  form = forms.find { |f| f.include?(needle) }
  abort "FAIL: no #{ARGV[2]} form in consent page" unless form

  fields = form.scan(/<input[^>]*name="([^"]+)"[^>]*value="([^"]*)"[^>]*>/)
  File.write(ARGV[3], URI.encode_www_form(fields))
when "config_settings"
  html = File.read(ARGV[1])
  overrides = ARGV[4..].to_h { |pair| pair.split("=", 2) }
  fields = complete_settings_fields(html, overrides)
  body = { "_method" => "patch", "_csrf_token" => ARGV[3] }.merge(fields)
  File.write(ARGV[2], URI.encode_www_form(body))
when "parse_query"
  query = URI.parse(ARGV[1]).query.to_s
  URI.decode_www_form(query).each { |key, value| puts "#{key}=#{value}" }
else
  abort "usage: smoke_helper.rb consent_fields <file> <true|false> <out> | " \
        "config_settings <html> <out> <csrf> key=value ... | parse_query <url>"
end
