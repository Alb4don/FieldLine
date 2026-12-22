import { PRODUCT } from './labels.js';

export const renderJson = (report) => `${JSON.stringify({ tool: PRODUCT, format: 1, ...report }, null, 2)}\n`;
