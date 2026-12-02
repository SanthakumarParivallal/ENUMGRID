export default {
  plugins: {
    // Tailwind v4 ships its own PostCSS plugin package and bundles autoprefixing
    // (via Lightning CSS) internally, so the standalone `tailwindcss` + `autoprefixer`
    // plugins of v3 are replaced by this single entry.
    '@tailwindcss/postcss': {},
  },
};
