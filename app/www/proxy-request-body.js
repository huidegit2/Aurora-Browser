'use strict';

// Service Worker 与页面侧 Epoxy 共用同一上限，与服务端代理的请求体限制一致。
// 使用 var 确保在慢速网络触发脚本重试加载时保持幂等，不抛出重复声明 SyntaxError。
var MAX_PROXY_REQUEST_BODY_BYTES = 32 * 1024 * 1024;

function checkProxyBodySize(bytes, maxBytes = MAX_PROXY_REQUEST_BODY_BYTES) {
  if (!Number.isSafeInteger(bytes) || bytes < 0) {
    const error = new TypeError('无法确定代理请求体大小');
    error.code = 'UNSUPPORTED_REQUEST_BODY';
    throw error;
  }
  if (bytes > maxBytes) {
    const error = new Error('代理请求体不能超过 32 MiB');
    error.code = 'REQUEST_BODY_TOO_LARGE';
    throw error;
  }
}

function proxyBodyByteLength(body) {
  if (typeof body === 'string') return new TextEncoder().encode(body).byteLength;
  if (typeof URLSearchParams === 'function' && body instanceof URLSearchParams) {
    return new TextEncoder().encode(body.toString()).byteLength;
  }
  return body.byteLength ?? body.size;
}

async function bufferProxyRequestBody(body, maxBytes = MAX_PROXY_REQUEST_BODY_BYTES) {
  if (body == null) return body;
  if (typeof body.getReader !== 'function') {
    checkProxyBodySize(proxyBodyByteLength(body), maxBytes);
    return body;
  }

  const reader = body.getReader();
  const chunks = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value.byteLength) continue;
      if (!ArrayBuffer.isView(value)) {
        throw Object.assign(new TypeError('代理请求流必须包含字节数据'), { code: 'UNSUPPORTED_REQUEST_BODY' });
      }
      totalBytes += value.byteLength;
      checkProxyBodySize(totalBytes, maxBytes);
      chunks.push(value);
    }
  } catch (error) {
    reader.cancel(error).catch(() => {});
    throw error;
  } finally {
    reader.releaseLock();
  }

  const bytes = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes.buffer;
}
