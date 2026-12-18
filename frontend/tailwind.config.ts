import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./src/pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        cobalt: {
          DEFAULT: "#0038A8",
          deep: "#002270",
          midnight: "#0B1F5E",
          glass: "#002B80",
          bright: "#1D4ED8",
          ice: "#B8CCF0",
        },
        navy: {
          DEFAULT: "#0A1628",
          slate: "#4A5B75",
        },
        surface: {
          white: "#FFFFFF",
          ice: "#F7F9FC",
        },
        coral: {
          DEFAULT: "#FF4D2E",
          soft: "#FFF1EE",
        },
      },
      fontFamily: {
        display: ["var(--font-jakarta)", "Plus Jakarta Sans", "system-ui", "sans-serif"],
        sans: ["var(--font-inter)", "Inter", "system-ui", "sans-serif"],
        mono: ["var(--font-jetbrains)", "JetBrains Mono", "ui-monospace", "monospace"],
      },
      letterSpacing: {
        editorial: "-0.03em",
        tighter: "-0.025em",
      },
      borderColor: {
        hairline: "rgba(10, 22, 40, 0.10)",
        "hairline-cobalt": "rgba(255, 255, 255, 0.16)",
      },
    },
  },
  plugins: [],
};

export default config;
