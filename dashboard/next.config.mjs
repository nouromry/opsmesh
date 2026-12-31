/** Static export only: the gateway serves out/ at /dashboard/. No Node server runs in the cluster. */
const config = {
  output: "export",
  basePath: "/dashboard",
  trailingSlash: true,
  images: { unoptimized: true },
  poweredByHeader: false,
  reactStrictMode: true,
  productionBrowserSourceMaps: false,
};

export default config;
