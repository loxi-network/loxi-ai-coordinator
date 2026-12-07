const fs = require('node:fs');
const path = require('node:path');
const file = path.resolve(__dirname, '../../target/wasm32-unknown-unknown/debug/examples/coordinator_wasm_fixture.wasm');
const moduleBytes = fs.readFileSync(file);
WebAssembly.instantiate(moduleBytes, {}).then(({instance}) => {
  if (instance.exports.coordinator_fixture() !== 1) throw new Error('coordinator fixture failed');
  console.log('Coordinator WASM: native-tools + JSON mission/restore fixtures PASS');
}).catch(error => { console.error(error); process.exitCode = 1; });
