/**
 * Local stdio MCP server for rust-todo.
 *
 * Runs on your machine, launched by your MCP client. No hosting, no accounts.
 * It talks to a public MQTT broker over WSS, the same broker the PWA uses, and
 * publishes with the retain flag so the broker itself acts as the store — which
 * is how two devices sync without a backend.
 *
 * The server only ever handles ciphertext. It cannot read todos, and it does
 * not need the pairing token.
 *
 * Tools: sync_read, sync_write, sync_status
 *
 * Env:
 *   MQTT_URL     default wss://broker.emqx.io:8084/mqtt
 *   MQTT_WAIT_MS default 4000
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import mqtt, { type MqttClient } from "mqtt";
import { z } from "zod";

const BROKER = process.env.MQTT_URL ?? "wss://broker.emqx.io:8084/mqtt";
const WAIT_MS = Number(process.env.MQTT_WAIT_MS ?? 4000);
const TOPIC_PREFIX = "rust-todo/v1/";

const roomSchema = z
  .string()
  .regex(/^[a-f0-9]{64}$/, "room must be 64 lowercase hex characters");

let client: MqttClient | null = null;

function connect(): MqttClient {
  if (client) return client;
  client = mqtt.connect(BROKER, {
    clientId: `rust-todo-mcp-${Math.random().toString(16).slice(2, 10)}`,
    clean: true,
    reconnectPeriod: 2000,
    connectTimeout: 10_000,
  });
  return client;
}

function topicFor(room: string): string {
  return `${TOPIC_PREFIX}${room}`;
}

/** Subscribe and resolve with the retained message, or null after a timeout. */
function readRetained(room: string, waitMs: number): Promise<string | null> {
  const c = connect();
  const topic = topicFor(room);

  return new Promise((resolve, reject) => {
    let settled = false;

    const finish = (value: string | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      c.removeListener("message", onMessage);
      c.unsubscribe(topic, () => {});
      resolve(value);
    };

    const onMessage = (received: string, payload: Buffer) => {
      if (received === topic) finish(payload.toString("utf8"));
    };

    const timer = setTimeout(() => finish(null), waitMs);

    c.on("message", onMessage);
    c.subscribe(topic, { qos: 1 }, (err) => {
      if (err) {
        settled = true;
        clearTimeout(timer);
        c.removeListener("message", onMessage);
        reject(new Error(`subscribe failed: ${err.message}`));
      }
    });
  });
}

function publish(room: string, blob: string): Promise<void> {
  const c = connect();
  const topic = topicFor(room);

  return new Promise((resolve, reject) => {
    c.publish(topic, blob, { qos: 1, retain: true }, (err) => {
      if (err) reject(new Error(`publish failed: ${err.message}`));
      else resolve();
    });
  });
}

const server = new McpServer({ name: "rust-todo-sync", version: "1.0.0" });

server.registerTool(
  "sync_read",
  {
    title: "Read sync blob",
    description:
      "Read the retained encrypted blob for a room from the MQTT broker. The payload is ciphertext; decrypting it needs the pairing token, which this server never sees.",
    inputSchema: { room: roomSchema },
  },
  async ({ room }) => {
    const blob = await readRetained(room, WAIT_MS);
    return {
      content: [
        {
          type: "text",
          text: blob === null ? "no retained blob for this room" : blob,
        },
      ],
    };
  },
);

server.registerTool(
  "sync_write",
  {
    title: "Write sync blob",
    description:
      "Publish an encrypted blob for a room with the retain flag, replacing any existing one. The broker stores it opaquely.",
    inputSchema: {
      room: roomSchema,
      blob: z.string().min(1).max(128 * 1024),
    },
  },
  async ({ room, blob }) => {
    await publish(room, blob);
    return { content: [{ type: "text", text: `published ${blob.length} bytes` }] };
  },
);

server.registerTool(
  "sync_status",
  {
    title: "Sync status",
    description: "Report whether a room has a retained blob and how large it is.",
    inputSchema: { room: roomSchema },
  },
  async ({ room }) => {
    const blob = await readRetained(room, WAIT_MS);
    return {
      content: [
        {
          type: "text",
          text: blob === null ? "empty" : `present, ${blob.length} bytes`,
        },
      ],
    };
  },
);

const transport = new StdioServerTransport();
await server.connect(transport);

// Never write to stdout: it is the MCP channel. Diagnostics go to stderr.
console.error(`rust-todo-sync MCP ready (broker: ${BROKER})`);

process.on("SIGINT", () => {
  client?.end(true);
  process.exit(0);
});
