import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { sha256Hex } from './canonical';
import type { EvidenceArtifactRef } from './types';

export interface ArtifactStore {
  put(content: string | Uint8Array, meta: { name: string; mediaType: string }): Promise<EvidenceArtifactRef>;
  get(hash: string): Promise<Uint8Array | null>;
  has(hash: string): Promise<boolean>;
}

const HASH_PATTERN = /^[a-f0-9]{64}$/;

function toBytes(content: string | Uint8Array): Uint8Array {
  return typeof content === 'string' ? Buffer.from(content, 'utf8') : content;
}

export class MemoryArtifactStore implements ArtifactStore {
  private readonly items = new Map<string, { bytes: Uint8Array; name: string; mediaType: string }>();

  async put(content: string | Uint8Array, meta: { name: string; mediaType: string }): Promise<EvidenceArtifactRef> {
    const bytes = toBytes(content);
    const hash = sha256Hex(bytes);
    const existing = this.items.get(hash);
    if (existing) {
      return { hash, size: existing.bytes.byteLength, mediaType: existing.mediaType, name: existing.name };
    }
    this.items.set(hash, { bytes: Buffer.from(bytes), name: meta.name, mediaType: meta.mediaType });
    return { hash, size: bytes.byteLength, mediaType: meta.mediaType, name: meta.name };
  }

  async get(hash: string): Promise<Uint8Array | null> {
    if (!HASH_PATTERN.test(hash)) return null;
    const item = this.items.get(hash);
    return item ? Buffer.from(item.bytes) : null;
  }

  async has(hash: string): Promise<boolean> {
    return HASH_PATTERN.test(hash) && this.items.has(hash);
  }
}

/** Content-addressed local filesystem store. Key = SHA-256 of the artefact bytes. */
export class LocalArtifactStore implements ArtifactStore {
  private readonly root: string;

  constructor(rootDir: string) {
    this.root = resolve(rootDir);
  }

  private pathFor(hash: string): string {
    if (!HASH_PATTERN.test(hash)) throw new Error('Invalid artifact hash');
    return join(this.root, hash.slice(0, 2), hash);
  }

  async put(content: string | Uint8Array, meta: { name: string; mediaType: string }): Promise<EvidenceArtifactRef> {
    const bytes = Buffer.from(toBytes(content));
    const hash = sha256Hex(bytes);
    const target = this.pathFor(hash);
    if (!existsSync(target)) {
      await mkdir(join(this.root, hash.slice(0, 2)), { recursive: true });
      const tmp = `${target}.${randomUUID()}.tmp`;
      await writeFile(tmp, bytes);
      await rename(tmp, target);
    }
    return { hash, size: bytes.byteLength, mediaType: meta.mediaType, name: meta.name };
  }

  async get(hash: string): Promise<Uint8Array | null> {
    try {
      return await readFile(this.pathFor(hash));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
      throw error;
    }
  }

  async has(hash: string): Promise<boolean> {
    return HASH_PATTERN.test(hash) && existsSync(this.pathFor(hash));
  }
}

export interface S3ArtifactStoreConfig {
  bucket: string;
  region: string;
  endpoint?: string;
  accessKeyId?: string;
  secretAccessKey?: string;
  forcePathStyle?: boolean;
}

/** S3-compatible object storage. Works with AWS S3, MinIO, Cloudflare R2 and similar services. */
export class S3ArtifactStore implements ArtifactStore {
  private clientPromise: Promise<import('@aws-sdk/client-s3').S3Client> | null = null;

  constructor(private readonly config: S3ArtifactStoreConfig) {}

  private client(): Promise<import('@aws-sdk/client-s3').S3Client> {
    if (!this.clientPromise) {
      this.clientPromise = import('@aws-sdk/client-s3').then(({ S3Client }) => {
        return new S3Client({
          region: this.config.region,
          endpoint: this.config.endpoint,
          forcePathStyle: this.config.forcePathStyle,
          credentials:
            this.config.accessKeyId && this.config.secretAccessKey
              ? { accessKeyId: this.config.accessKeyId, secretAccessKey: this.config.secretAccessKey }
              : undefined,
        });
      });
    }
    return this.clientPromise;
  }

  private key(hash: string): string {
    if (!HASH_PATTERN.test(hash)) throw new Error('Invalid artifact hash');
    return `artifacts/${hash}`;
  }

  async put(content: string | Uint8Array, meta: { name: string; mediaType: string }): Promise<EvidenceArtifactRef> {
    const bytes = Buffer.from(toBytes(content));
    const hash = sha256Hex(bytes);
    const { PutObjectCommand } = await import('@aws-sdk/client-s3');
    const client = await this.client();
    await client.send(
      new PutObjectCommand({
        Bucket: this.config.bucket,
        Key: this.key(hash),
        Body: bytes,
        ContentType: meta.mediaType,
        Metadata: { artifactname: encodeURIComponent(meta.name) },
      }),
    );
    return { hash, size: bytes.byteLength, mediaType: meta.mediaType, name: meta.name };
  }

  async get(hash: string): Promise<Uint8Array | null> {
    const { GetObjectCommand } = await import('@aws-sdk/client-s3');
    const client = await this.client();
    try {
      const response = await client.send(new GetObjectCommand({ Bucket: this.config.bucket, Key: this.key(hash) }));
      const body = response.Body as { transformToByteArray?: () => Promise<Uint8Array> } | undefined;
      if (!body || typeof body.transformToByteArray !== 'function') return null;
      return Buffer.from(await body.transformToByteArray());
    } catch (error) {
      const status = (error as { $metadata?: { httpStatusCode?: number } }).$metadata?.httpStatusCode;
      if (status === 404) return null;
      throw error;
    }
  }

  async has(hash: string): Promise<boolean> {
    const { HeadObjectCommand } = await import('@aws-sdk/client-s3');
    const client = await this.client();
    try {
      await client.send(new HeadObjectCommand({ Bucket: this.config.bucket, Key: this.key(hash) }));
      return true;
    } catch (error) {
      const status = (error as { $metadata?: { httpStatusCode?: number } }).$metadata?.httpStatusCode;
      if (status === 404) return false;
      throw error;
    }
  }
}

export function createArtifactStoreFromConfig(config: {
  artifactDriver: 'local' | 'memory' | 's3';
  dataDir: string;
  s3?: S3ArtifactStoreConfig;
}): ArtifactStore {
  if (config.artifactDriver === 'memory') return new MemoryArtifactStore();
  if (config.artifactDriver === 's3') {
    if (!config.s3) throw new Error('S3 artifact store requires S3 configuration');
    return new S3ArtifactStore(config.s3);
  }
  return new LocalArtifactStore(join(config.dataDir, 'artifacts'));
}
