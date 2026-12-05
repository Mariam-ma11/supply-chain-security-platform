import {defineConfig} from 'vite';
const proxy = {'/api/v1': {target:'http://127.0.0.1:8090',changeOrigin:false}, '/health':{target:'http://127.0.0.1:8090'}, '/ready':{target:'http://127.0.0.1:8090'}};
export default defineConfig({server:{host:'127.0.0.1',port:5178,strictPort:true,proxy},preview:{host:'127.0.0.1',port:5178,strictPort:true,proxy}});
