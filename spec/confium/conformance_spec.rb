# frozen_string_literal: true

require 'json'
require 'confium'

RSpec.describe 'Confium conformance corpus replay' do
  def corpus_dir
    env_dir = ENV.fetch('CONFIUM_CONFORMANCE_DIR', nil)
    return env_dir if env_dir && Dir.exist?(env_dir)

    sibling = File.expand_path('../../../confium/crates/confium-conformance/fixtures', __dir__)
    return sibling if Dir.exist?(sibling)

    checked_out = File.expand_path('../../.conformance-src/crates/confium-conformance/fixtures', __dir__)
    return checked_out if Dir.exist?(checked_out)

    nil
  end

  def hex_to_bytes(hex)
    [hex].pack('H*')
  end

  it 'verifies freshly generated CMP20 signatures and rejects malformed inputs' do
    kg = Confium::TC::Cmp20.keygen(2, 3)
    msg = 'ruby cmp20 verify smoke'
    sig = Confium::TC::Cmp20.sign(kg['shares'][0, 2], 2, msg)

    expect(Confium::TC::Cmp20.verify(kg['public_key'], msg, sig)).to be true
    expect(Confium::TC::Cmp20.verify(kg['public_key'], msg, sig, 'P-256')).to be true
    expect(Confium::TC::Cmp20.verify(kg['public_key'], 'tampered', sig)).to be false
    expect(Confium::TC::Cmp20.verify(kg['public_key'], msg, 'short')).to be false
    expect(Confium::TC::Cmp20.verify('bad-pk', msg, sig)).to be false
    expect { Confium::TC::Cmp20.verify(kg['public_key'], msg, sig, 'secp999r1') }
      .to raise_error(ArgumentError)
  end

  it 'rejects malformed ML-DSA inputs cleanly and raises on unknown parameter sets' do
    expect(Confium::TC::MlDsa.verify('short', 'msg', 'short', 'ML-DSA-44')).to be false
    expect(Confium::TC::MlDsa.verify('short', 'msg', 'short', 'ML-DSA-65')).to be false
    expect(Confium::TC::MlDsa.verify('short', 'msg', 'short', 'ML-DSA-87')).to be false
    expect { Confium::TC::MlDsa.verify('pk', 'msg', 'sig', 'ML-DSA-99') }
      .to raise_error(ArgumentError)
  end

  it 'replays every scheme and verdict in the shared conformance corpus' do
    dir = corpus_dir
    skip 'CONFIUM_CONFORMANCE_DIR not set and sibling confium checkout absent' unless dir

    files = Dir.children(dir).select { |f| f.end_with?('.json') }.sort.map { |f| File.join(dir, f) }
    expect(files).not_to be_empty

    checked = 0
    files.each do |path|
      corpus = JSON.parse(File.read(path))
      expect(corpus['schema']).to eq(1), "#{path}: unexpected corpus schema"
      scheme = corpus['scheme']
      pk = hex_to_bytes(corpus['public_key_hex'])

      corpus['cases'].each do |tc|
        msg = hex_to_bytes(tc['message_hex'])
        sig = hex_to_bytes(tc['signature_hex'])
        expected = tc['verdict']

        got = case scheme
              when 'CMP20-ECDSA-P256'
                Confium::TC::Cmp20.verify(pk, msg, sig, 'P-256')
              when 'CMP20-ECDSA-P384'
                Confium::TC::Cmp20.verify(pk, msg, sig, 'P-384')
              when 'CMP20-ECDSA-P521'
                Confium::TC::Cmp20.verify(pk, msg, sig, 'P-521')
              when 'CMP20-ECDSA-BP512'
                Confium::TC::Cmp20.verify(pk, msg, sig, 'BP512')
              when 'CMP20-ECDSA-SECP256K1'
                Confium::TC::Cmp20.verify(pk, msg, sig, 'SECP256K1')
              when 'Threshold-ML-DSA-44'
                Confium::TC::MlDsa.verify(pk, msg, sig, 'ML-DSA-44')
              when 'Threshold-ML-DSA-65'
                Confium::TC::MlDsa.verify(pk, msg, sig, 'ML-DSA-65')
              when 'Threshold-ML-DSA-87'
                Confium::TC::MlDsa.verify(pk, msg, sig, 'ML-DSA-87')
              else
                raise "unhandled conformance scheme #{scheme.inspect}"
              end

        expect(got).to eq(expected), "#{scheme} / #{tc['name']}: got #{got}, want #{expected}"
        checked += 1
      end
    end

    expect(checked).to be >= 24
  end
end
