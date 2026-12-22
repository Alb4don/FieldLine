export const fail = (severity, text) => ({ status: 'fail', severity, text });

export const warning = (severity, text) => ({ status: 'warning', severity, text });

export const absent = (status) => ({ issues: [{ status }] });
