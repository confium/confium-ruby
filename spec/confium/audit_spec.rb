# frozen_string_literal: true

require 'confium'
require 'tmpdir'

RSpec.describe Confium::Audit do
  after { Confium::Audit.sink = nil }

  describe '.sink= / .sink' do
    it 'returns nil by default' do
      expect(described_class.sink).to be_nil
    end

    it 'stores the sink globally' do
      sink = Confium::Audit::MemorySink.new
      described_class.sink = sink
      expect(described_class.sink).to be(sink)
    end
  end

  describe '.enabled?' do
    it 'is false when no sink is set' do
      expect(described_class.enabled?).to be(false)
    end

    it 'is true when a sink is set' do
      described_class.sink = Confium::Audit::MemorySink.new
      expect(described_class.enabled?).to be(true)
    end
  end

  describe Confium::Audit::Record do
    let(:record) do
      described_class.new(
        operation: 'composite_sign',
        timestamp: '2026-08-24T12:00:00Z',
        actor: 'alice',
        algorithm: 'Ed25519+P256',
        payload_hash: 'deadbeef',
        result: 'success'
      )
    end

    it 'exposes typed attributes' do
      expect(record.timestamp).to eq(Time.utc(2026, 8, 24, 12, 0, 0))
      expect(record.operation).to eq('composite_sign')
      expect(record.actor).to eq('alice')
      expect(record.algorithm).to eq('Ed25519+P256')
      expect(record.payload_hash).to eq('deadbeef')
      expect(record.result).to eq('success')
      expect(record.error).to be_nil
    end

    it 'answers success? and failure?' do
      expect(record.success?).to be(true)
      expect(record.failure?).to be(false)

      failed = described_class.new(operation: 'x', result: 'failure', error: 'boom')
      expect(failed.failure?).to be(true)
      expect(failed.success?).to be(false)
      expect(failed.error).to eq('boom')
    end

    it 'renders the String-keyed hash without nil optional fields' do
      expect(record.to_h).to eq(
        'timestamp' => '2026-08-24T12:00:00Z',
        'operation' => 'composite_sign',
        'actor' => 'alice',
        'algorithm' => 'Ed25519+P256',
        'payload_hash' => 'deadbeef',
        'result' => 'success'
      )
      expect(record.to_h).not_to have_key('error')
    end

    it 'serializes to one-line JSON' do
      expect(JSON.parse(record.to_json)['operation']).to eq('composite_sign')
    end

    it 'builds from the attribute hash' do
      expect(described_class.from_hash(record.to_h)).to eq(record)
    end
  end

  describe Confium::Audit::MemorySink do
    it 'starts empty' do
      sink = described_class.new
      expect(sink.records).to eq([])
    end

    it 'appends records via #write' do
      sink = described_class.new
      record = Confium::Audit::Record.new(
        timestamp: '2026-01-01T00:00:00Z',
        operation: 'test'
      )
      sink.write(record)
      expect(sink.records.length).to eq(1)
      expect(sink.records.first.operation).to eq('test')
      expect(sink.records.first).to be(record)
    end

    it 'clears records on #clear' do
      sink = described_class.new
      sink.write(Confium::Audit::Record.new(operation: 'test'))
      sink.clear
      expect(sink.records).to be_empty
    end
  end

  describe Confium::Audit::FileSink do
    it 'appends one JSON record per line' do
      Dir.mktmpdir do |dir|
        path = File.join(dir, 'audit.log')
        sink = described_class.new(path)
        sink.write(Confium::Audit::Record.new(timestamp: '2026-01-01T00:00:00Z', operation: 'a'))
        sink.write(Confium::Audit::Record.new(timestamp: '2026-01-02T00:00:00Z', operation: 'b'))
        sink.close
        lines = File.read(path).lines
        expect(lines.length).to eq(2)
        expect(JSON.parse(lines[0])['operation']).to eq('a')
        expect(JSON.parse(lines[1])['operation']).to eq('b')
      end
    end

    it 'opens in append mode so existing records survive' do
      Dir.mktmpdir do |dir|
        path = File.join(dir, 'audit.log')
        File.write(path, "{\"operation\":\"prior\"}\n")
        sink = described_class.new(path)
        sink.write(Confium::Audit::Record.new(operation: 'new'))
        sink.close
        lines = File.read(path).lines
        expect(lines.length).to eq(2)
        expect(JSON.parse(lines[0])['operation']).to eq('prior')
        expect(JSON.parse(lines[1])['operation']).to eq('new')
      end
    end

    it 'is idempotent on close' do
      Dir.mktmpdir do |dir|
        sink = described_class.new(File.join(dir, 'audit.log'))
        sink.close
        expect { sink.close }.not_to raise_error
      end
    end
  end

  describe '.record routing' do
    it 'delivers records to a configured MemorySink' do
      sink = Confium::Audit::MemorySink.new
      described_class.sink = sink
      described_class.record(
        'composite_sign',
        '0123456789abcdef',
        'success',
        nil,
        'Ed25519+P256',
        nil
      )
      expect(sink.records.length).to eq(1)
      record = sink.records.first
      expect(record).to be_a(Confium::Audit::Record)
      expect(record.operation).to eq('composite_sign')
      expect(record.result).to eq('success')
      expect(record.algorithm).to eq('Ed25519+P256')
      expect(record.payload_hash).to eq('0123456789abcdef')
      expect(record.timestamp).to be_a(Time)
      expect(record.timestamp.utc.iso8601).to match(/\A\d{4}-\d{2}-\d{2}T/)
    end

    it 'is a no-op when no sink is set' do
      expect do
        described_class.record('noop_op', 'deadbeef', 'success', nil, nil, nil)
      end.not_to raise_error
    end
  end
end
