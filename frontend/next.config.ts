import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  env: {
    NEXT_PUBLIC_DEPLOY_TARGET: process.env.VERCEL ? "vercel" : "",
  },
};

export default nextConfig;
