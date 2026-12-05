import {defineConfig} from '@playwright/test';
export default defineConfig({testDir:'./tests',testMatch:'*.spec.mjs',workers:1,retries:0,timeout:780000,use:{baseURL:'http://127.0.0.1:5178',headless:true,...(process.env.DEPSCOPE_M8_USE_CHROME==='yes'?{channel:'chrome'}:{}),trace:'off',screenshot:'off',video:'off'},reporter:'line'});
