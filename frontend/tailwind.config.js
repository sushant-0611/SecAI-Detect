/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        darkbg: '#0B1120',
        secondarybg: '#111827',
        cardbg: '#172033',
        primary: '#6366F1',
        secondary: '#06B6D4',
        success: '#22C55E',
        warning: '#F59E0B',
        critical: '#EF4444',
      },
    },
  },
  plugins: [],
}
