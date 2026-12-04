# XP25 website

This is a pre-rendered React site. Its public content is limited to summaries of XP25 engineering work. It does not publish source trees, guest media, private inventories or logs.

Run `npm ci` and `npm run build`. Set `XP25_SITE_URL=https://your-hostname` for canonical metadata, sitemap and llms.txt. Build output defaults to `../.work/xp25-website/dist`. The CloudFormation template provisions a private S3 origin and CloudFront origin access control. Publishing and distribution configuration are managed separately from the operating-system engineering images.

The assistant icons were converted from project-built ICO assets. The images are captures from XP25 guest sessions. The local provenance record is .work/xp25-website/image-provenance.json and the new RoverAI capture is .work/xp25-website/rover-capture/rover.png.
