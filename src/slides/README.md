# Slide Scenario 1–7

Bộ slide (16:9) dựng bằng `pptxgenjs`, lấy nội dung và ảnh từ `src/scenarios/s1|s2|s3|s4|s5|s6|s7`. Hiện có **54 trang**.

```bash
cd src/slides
npm install
npm run build      # security-onion-s1-s7.pptx (lời thoại nằm trong ghi chú người nói)
npm run pdf        # cần LibreOffice, ra security-onion-s1-s7.pdf
```

Cấu trúc:

- `lib/deck.js`: theme, bố cục (`title`, `section`, `cards`, `table`, `figure`, `terminal`, `stats`, `twoUp`, `closing`), đo ảnh, xuất file. Interface duy nhất: `buildDeck({...})`.
- `content/*.js`: chỉ khai báo dữ liệu, mỗi slide là `{ layout, ...trường }`. Sửa chữ hoặc đổi thứ tự ở đây.
- `build.js`: ghép các file nội dung thành một bộ.

Thêm slide: thêm một phần tử vào `slides` của file tương ứng. Thêm scenario: tạo `content/sN.js` và đưa vào `scenarios` trong `build.js`.
