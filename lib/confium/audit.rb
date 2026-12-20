# frozen_string_literal: true

# Audit log sink hierarchy.
#
# Sinks receive a typed {Record} for every signed event. The Rust
# extension fires events on every signing / verification / encryption
# op; the Ruby side routes them to the configured sink via
# {Confium::Audit.sink=}.
#
# Three reference sinks are shipped: {FileSink} (append-only file),
# {MemorySink} (in-memory, for testing), {StderrSink} (one-line JSON
# per record). Custom sinks can subclass {Sink} for HTTP / syslog /
# Kafka backends.

require 'json'
require 'time'

module Confium
  module Audit
    # One audit event, as delivered to every sink. Value object.
    #
    # - {#timestamp}    — Time (UTC)
    # - {#operation}    — short slug like `"composite_sign"`
    # - {#actor}        — optional String
    # - {#algorithm}    — optional String
    # - {#payload_hash} — hex SHA-256 of the signed bytes (`""` when none)
    # - {#result}       — `"success"` or `"failure"`
    # - {#error}        — optional String, on failure
    #
    # {#to_h} renders the String-keyed attribute Hash; {#to_json} gives
    # the one-line JSON the file sinks write.
    class Record
      SUCCESS = 'success'
      FAILURE = 'failure'

      attr_reader :timestamp, :operation, :actor, :algorithm, :payload_hash, :result, :error

      # Build a record. `timestamp` accepts a Time or an ISO8601 / RFC
      # 3339 string; a missing timestamp defaults to now (UTC).
      def initialize(operation:, timestamp: nil, actor: nil, algorithm: nil,
                     payload_hash: '', result: SUCCESS, error: nil)
        @timestamp = coerce_time(timestamp)
        @operation = operation
        @actor = actor
        @algorithm = algorithm
        @payload_hash = payload_hash.to_s
        @result = result
        @error = error
      end

      # Build a Record from the String-keyed attribute Hash the native
      # extension assembles per event.
      def self.from_hash(hash)
        new(
          timestamp: hash['timestamp'],
          operation: hash['operation'],
          actor: hash['actor'],
          algorithm: hash['algorithm'],
          payload_hash: hash['payload_hash'],
          result: hash['result'] || SUCCESS,
          error: hash['error']
        )
      end

      def success?
        result == SUCCESS
      end

      def failure?
        !success?
      end

      # String-keyed Hash view of the record. Absent optional fields
      # are omitted, matching the pre-Record wire shape.
      def to_h
        {
          'timestamp' => timestamp.utc.iso8601,
          'operation' => operation,
          'actor' => actor,
          'algorithm' => algorithm,
          'payload_hash' => payload_hash,
          'result' => result,
          'error' => error
        }.compact
      end

      def to_json(state = nil)
        return to_h.to_json if state.nil?

        to_h.to_json(state)
      end

      def ==(other)
        other.is_a?(Record) && to_h == other.to_h
      end
      alias eql? ==

      def hash
        to_h.hash
      end

      def inspect
        "#<Confium::Audit::Record #{to_h.inspect}>"
      end

      private

      def coerce_time(value)
        return Time.now.utc if value.nil?
        return value.getutc if value.is_a?(Time)

        Time.parse(value.to_s).utc
      rescue ArgumentError
        Time.now.utc
      end
    end

    # Base class for audit sinks. Subclasses override {#write} and
    # optionally {#close}. The contract:
    #
    # - #write(record) — synchronously emit the {Record}. Raise on
    #   failure; the exception propagates back through the caller.
    # - #close — flush and release resources. Safe to call multiple
    #   times.
    class Sink
      # Persist an audit {Record}.
      def write(_record)
        raise NotImplementedError, "#{self.class} must implement #write"
      end

      # Treat the Sink as a callable — delegates to {#write}. The Rust
      # extension's audit module fires events by calling `.call(record)`
      # on whatever is in `Confium::Audit.sink`, so this lets both
      # Proc-based and Object-based sinks work through the same
      # dispatch point.
      def call(record)
        write(record)
      end

      def close
        # default no-op
      end
    end

    # In-memory sink. Records are collected in `#records` and inspected
    # in specs. Implements `#clear` for resetting between tests.
    #
    # Includes Enumerable so callers can iterate, filter, and reduce
    # over recorded events directly:
    #
    #     sink.select { |r| r.operation == "composite_sign" }
    #     sink.count { |r| r.failure? }
    #     sink.find { |r| r.actor == "director-1" }
    class MemorySink < Sink
      include Enumerable

      attr_reader :records

      def initialize
        # @type ivar @records: Array[Confium::Audit::Record]
        @records = []
      end

      def write(record)
        @records << record
        self
      end

      def clear
        @records.clear
      end

      # Enumerable contract: yield each record in insertion order.
      def each(&)
        @records.each(&)
      end
    end

    # Stderr sink — emits each record as a one-line JSON object.
    # Suitable for development and CI; for production prefer
    # {FileSink} or a structured-logging sink.
    class StderrSink < Sink
      def initialize(io: $stderr)
        @io = io
      end

      def write(record)
        @io.puts(record.to_json)
      end
    end

    # Append-only file sink. The path is opened in append mode; each
    # record is written as a single line followed by a newline.
    # Concurrent writes from multiple processes are NOT supported —
    # serialize audit traffic through this sink to a single writer for
    # multi-process deployments.
    class FileSink < Sink
      attr_reader :path

      def initialize(path)
        @path = path
        @io = File.open(path, 'a')
        @io.sync = true
      end

      def write(record)
        @io.puts(record.to_json)
      end

      def close
        @io.close unless @io.closed?
      end
    end
  end
end

require_relative 'audit/otlp_sink'
