const fs = require('fs');

const SOURCE_URLS = [
    "https://github.com/whoahaow/rjsxrd/raw/refs/heads/main/githubmirror/bypass/bypass-all.txt",
    "https://github.com/0xRadikal/Free-v2ray-Configs/raw/refs/heads/main/all/configs.txt"
];

const NEW_IP = "104.18.37.127";

async function generate() {
    console.log("Downloading configs from sources...");
    let allLines = [];

    for (const url of SOURCE_URLS) {
        try {
            const res = await fetch(url);
            const text = await res.text();
            allLines = allLines.concat(text.split('\n').map(l => l.trim()).filter(l => l));
        } catch (e) {
            console.error(`Failed to fetch ${url}:`, e.message);
        }
    }

    console.log(`Total configs downloaded: ${allLines.length}`);
    const validConfigs = new Set();

    for (let line of allLines) {
        try {
            if (line.startsWith('vless://') || line.startsWith('trojan://')) {
                const url = new URL(line);
                const params = url.searchParams;

                // 1. الفلترة: غير XHTTP, TLS, و Port 443
                if (params.get('type') !== 'xhttp') continue;
                if (params.get('security') !== 'tls') continue;
                const port = url.port || '443';
                if (port !== '443') continue;

                // 2. التعديلات: حيد extra، فرض packet-up، وبدل IP
                params.delete('extra');
                params.set('mode', 'packet-up');
                url.hostname = NEW_IP;

                validConfigs.add(url.toString());

            } else if (line.startsWith('vmess://')) {
                // دعم VMess إذا كان XHTTP
                const b64 = line.slice(8);
                const decoded = Buffer.from(b64, 'base64').toString('utf-8');
                const config = JSON.parse(decoded);

                if (config.net !== 'xhttp') continue;
                if (config.tls !== 'tls') continue;
                if (String(config.port) !== '443') continue;

                delete config.extra;
                config.add = NEW_IP;
                
                // إرجاع التشفير لـ base64
                const newB64 = Buffer.from(JSON.stringify(config)).toString('base64');
                validConfigs.add('vmess://' + newB64);
            }
        } catch (e) {
            // تجاهل السطور لي فيها مشكل
        }
    }

    const finalList = Array.from(validConfigs);
    console.log(`Filtered valid XHTTP TLS 443 configs: ${finalList.length}`);

    fs.writeFileSync('sub.txt', finalList.join('\n'), 'utf-8');
    console.log("Saved to sub.txt");
}

generate();
