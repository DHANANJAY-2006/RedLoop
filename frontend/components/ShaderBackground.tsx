"use client";

import { useEffect, useRef } from "react";

const VERT = `#version 300 es
in vec2 a_pos;
void main() { gl_Position = vec4(a_pos, 0.0, 1.0); }
`;

// Kali-Red cyber atmosphere: directional upper scarlet ambient light +
// flowing obsidian-crimson volumetric fog + faint tactical coordinate grid.
const FRAG = `#version 300 es
precision highp float;
out vec4 outColor;
uniform vec2  u_res;
uniform float u_time;
uniform float u_motion; // 1.0 = animate, 0.0 = static

float hash(vec2 p) {
  p = fract(p * vec2(127.1, 311.7));
  p += dot(p, p + 34.23);
  return fract(p.x * p.y);
}

float vnoise(vec2 p) {
  vec2 i = floor(p);
  vec2 f = fract(p);
  vec2 u = f * f * (3.0 - 2.0 * f);
  float a = hash(i);
  float b = hash(i + vec2(1.0, 0.0));
  float c = hash(i + vec2(0.0, 1.0));
  float d = hash(i + vec2(1.0, 1.0));
  return mix(mix(a, b, u.x), mix(c, d, u.x), u.y);
}

float fbm(vec2 p) {
  float v = 0.0;
  float amp = 0.5;
  for (int i = 0; i < 4; i++) {
    v += amp * vnoise(p);
    p = p * 2.04 + vec2(1.9, -1.3);
    amp *= 0.5;
  }
  return v;
}

void main() {
  vec2 uv = gl_FragCoord.xy / u_res.xy;
  vec2 p  = (gl_FragCoord.xy - 0.5 * u_res.xy) / min(u_res.x, u_res.y);

  float t = u_time * 0.065 * u_motion;

  // Flowing lateral + rising crimson mist (no stagnant center ring).
  vec2 flow1 = vec2(uv.x * 2.4 + t * 0.55, uv.y * 1.6 - t * 0.35);
  vec2 flow2 = vec2(uv.x * 3.1 - t * 0.40, uv.y * 2.2 - t * 0.60);
  float fogA = fbm(flow1 + vec2(fbm(flow2), 0.0));
  float fogB = fbm(flow2 * 1.3 + vec2(0.0, fogA * 1.4));
  float fog = smoothstep(0.28, 0.88, fogA * 0.55 + fogB * 0.45);

  // Upper tactical spotlight beam (subtle Kali-red top-center illumination).
  float topLight = exp(-dot(uv - vec2(0.5, 0.88), uv - vec2(0.5, 0.88)) * 3.2);
  float cornerGlow = exp(-dot(uv - vec2(0.14, 0.18), uv - vec2(0.14, 0.18)) * 5.0);

  vec3 obsidian = vec3(0.016, 0.017, 0.024);
  vec3 deepCrimson = vec3(0.18, 0.022, 0.036);
  vec3 scarletMist = vec3(0.58, 0.055, 0.095);
  vec3 hotCore = vec3(0.90, 0.14, 0.19);

  vec3 col = obsidian;
  col = mix(col, deepCrimson, fog * 0.55 + topLight * 0.25);
  col += scarletMist * pow(fog, 1.55) * (0.28 + 0.32 * topLight + 0.18 * cornerGlow);
  col += hotCore * pow(fog, 3.0) * 0.14;

  // Faint Kali cyber tactical coordinate grid & horizon vignette.
  vec2 gridUv = abs(fract(gl_FragCoord.xy / 48.0 - 0.5) - 0.5) / fwidth(gl_FragCoord.xy / 48.0);
  float gridLine = 1.0 - min(min(gridUv.x, gridUv.y), 1.0);
  col += vec3(0.45, 0.06, 0.09) * gridLine * (0.045 + 0.03 * topLight);

  float edgeVignette = smoothstep(1.38, 0.30, length(p));
  col *= mix(0.60, 1.0, edgeVignette);

  // Micro film grain
  float grain = (hash(gl_FragCoord.xy + vec2(t * 45.0, 0.0)) - 0.5) * 0.016;
  col += grain;

  outColor = vec4(max(col, 0.0), 1.0);
}
`;

function compile(gl: WebGL2RenderingContext, type: number, src: string) {
  const sh = gl.createShader(type)!;
  gl.shaderSource(sh, src);
  gl.compileShader(sh);
  if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) {
    const log = gl.getShaderInfoLog(sh);
    gl.deleteShader(sh);
    throw new Error("Shader compile failed: " + log);
  }
  return sh;
}

export function ShaderBackground() {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const gl = canvas.getContext("webgl2", {
      antialias: false,
      alpha: false,
      premultipliedAlpha: false,
      powerPreference: "low-power",
    });
    if (!gl) return; // No WebGL2 — fall through to plain background.

    let program: WebGLProgram | null = null;
    let vao: WebGLVertexArrayObject | null = null;
    let buf: WebGLBuffer | null = null;
    try {
      const vs = compile(gl, gl.VERTEX_SHADER, VERT);
      const fs = compile(gl, gl.FRAGMENT_SHADER, FRAG);
      program = gl.createProgram()!;
      gl.attachShader(program, vs);
      gl.attachShader(program, fs);
      gl.linkProgram(program);
      gl.deleteShader(vs);
      gl.deleteShader(fs);
      if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
        throw new Error(gl.getProgramInfoLog(program) || "link failed");
      }
    } catch {
      return;
    }

    // Fullscreen triangle.
    vao = gl.createVertexArray();
    gl.bindVertexArray(vao);
    buf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.bufferData(
      gl.ARRAY_BUFFER,
      new Float32Array([-1, -1, 3, -1, -1, 3]),
      gl.STATIC_DRAW,
    );
    const aPos = gl.getAttribLocation(program, "a_pos");
    gl.enableVertexAttribArray(aPos);
    gl.vertexAttribPointer(aPos, 2, gl.FLOAT, false, 0, 0);

    const uRes = gl.getUniformLocation(program, "u_res");
    const uTime = gl.getUniformLocation(program, "u_time");
    const uMotion = gl.getUniformLocation(program, "u_motion");

    gl.useProgram(program);

    const reduceMotion =
      typeof window !== "undefined" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const motion = reduceMotion ? 0.0 : 1.0;

    const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    const resize = () => {
      const w = Math.floor(window.innerWidth * dpr);
      const h = Math.floor(window.innerHeight * dpr);
      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
      }
      gl.viewport(0, 0, w, h);
      gl.uniform2f(uRes, w, h);
    };
    resize();
    window.addEventListener("resize", resize);

    let raf = 0;
    let running = true;
    const start = performance.now();

    const frame = (now: number) => {
      if (!running) return;
      gl.uniform1f(uTime, (now - start) / 1000);
      gl.uniform1f(uMotion, motion);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
      // For reduced-motion users, draw once and stop.
      if (motion === 0.0) return;
      raf = requestAnimationFrame(frame);
    };
    raf = requestAnimationFrame(frame);

    const onVis = () => {
      if (document.hidden) {
        running = false;
        cancelAnimationFrame(raf);
      } else if (motion !== 0.0) {
        running = true;
        raf = requestAnimationFrame(frame);
      }
    };
    document.addEventListener("visibilitychange", onVis);

    return () => {
      running = false;
      cancelAnimationFrame(raf);
      window.removeEventListener("resize", resize);
      document.removeEventListener("visibilitychange", onVis);
      if (buf) gl.deleteBuffer(buf);
      if (vao) gl.deleteVertexArray(vao);
      if (program) gl.deleteProgram(program);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden
      className="pointer-events-none fixed inset-0 z-0 h-full w-full"
    />
  );
}
