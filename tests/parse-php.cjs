const fs = require('fs');
const path = require('path');
const Engine = require(process.env.PHP_PARSER_PATH || '../../FlarumXNChat/node_modules/php-parser');
const parser = new Engine({parser:{version:'8.3',suppressErrors:false},ast:{withPositions:true}});
const root=path.resolve(__dirname,'..');
let count=0;
function walk(dir){for(const ent of fs.readdirSync(dir,{withFileTypes:true})){if(['node_modules','vendor'].includes(ent.name))continue;const file=path.join(dir,ent.name);if(ent.isDirectory())walk(file);else if(file.endsWith('.php')){parser.parseCode(fs.readFileSync(file,'utf8'),file);console.log('PHP parse OK',path.relative(root,file));count++;}}}
walk(root);console.log(`${count} PHP files parsed (syntax only; not runtime tests).`);
