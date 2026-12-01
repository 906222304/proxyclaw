// Fallback version used when frontend checks or dev builds run without a
// CMake-generated build/generated/frontend/version.ts. CMake writes the real
// git-describe constant out-of-tree into the build directory and Vite aliases
// '@/version' there whenever it exists.
export const PROXYCLAW_VERSION: string = 'dev'
