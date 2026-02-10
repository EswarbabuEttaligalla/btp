import PyPDF2
import sys

def extract_text_from_pdf(pdf_path):
    """Extract text from PDF file"""
    try:
        with open(pdf_path, 'rb') as file:
            pdf_reader = PyPDF2.PdfReader(file)
            text = ""
            
            print(f"Total pages: {len(pdf_reader.pages)}\n")
            print("="*80)
            
            for page_num, page in enumerate(pdf_reader.pages, 1):
                page_text = page.extract_text()
                text += f"\n--- Page {page_num} ---\n{page_text}\n"
            
            return text
    except Exception as e:
        return f"Error: {str(e)}"

if __name__ == "__main__":
    pdf_path = r"c:\Users\eeswa\eswar\btp\sensors-25-06567-v2.pdf"
    extracted_text = extract_text_from_pdf(pdf_path)
    
    # Save to text file
    output_path = r"c:\Users\eeswa\eswar\btp\sensors-25-06567-v2.txt"
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(extracted_text)
    
    print(f"\nText extracted successfully!")
    print(f"Saved to: {output_path}")
    
    # Print first 2000 characters
    print("\n" + "="*80)
    print("PREVIEW (first 2000 characters):")
    print("="*80)
    print(extracted_text[:2000])
